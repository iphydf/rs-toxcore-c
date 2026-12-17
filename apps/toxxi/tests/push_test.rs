use tox_client::config::Config;
use tox_client::model::{DomainState, FriendInfo};
use tox_client::msg::{Cmd, IOAction, SystemEvent, ToxEvent};
use tox_client::sync::account::PushEndpoint;
use tox_client::sync::event::{Content, GraphId};
use tox_client::sync::protocol::{Features, SessionMessage};
use tox_client::sync::push::{Wake, body, derive, header, seal};
use tox_client::sync::store::EventStore;
use tox_client::utils::decode_hex;
use toxcore::tox::{Address, Connection, UserStatus};
use toxcore::types::{MessageType, PublicKey};
use toxxi::model::{Model, UiState};
use toxxi::msg::Msg;
use toxxi::update::{handle_command, update};

const ME: PublicKey = PublicKey([0u8; 32]);
const DEVICE: PublicKey = PublicKey([1u8; 32]);
const BOB: PublicKey = PublicKey([2u8; 32]);

fn hex(s: &str) -> Vec<u8> {
    decode_hex(s).unwrap()
}

// The example in RFC 8291, appendix A.
const UA_PUBLIC: &str = "042571b2becdfde360551aaf1ed0f4cd366c11cebe555f89bcb7b186a53339173168ece2ebe018597bd30479b86e3c8f8eced577ca59187e9246990db682008b0e";
const AS_PUBLIC: &str = "04fe33f4ab0dea71914db55823f73b54948f41306d920732dbb9a59a53286482200e597a7b7bc260ba1c227998580992e93973002f3012a28ae8f06bbb78e5ec0f";
const AUTH: &str = "05305932a1c7eabe13b6cec9fda48882";
const SALT: &str = "0c6bfaadad67958803092d454676f397";

#[test]
fn test_keys_are_derived_as_in_the_rfc() {
    let ecdh = hex("932acbd63208387133837b0cd995911c3441eb66000998614a592727aef6912b");
    let (cek, nonce) = derive(
        &ecdh,
        &hex(AUTH),
        &hex(UA_PUBLIC),
        &hex(AS_PUBLIC),
        &hex(SALT),
    )
    .unwrap();
    assert_eq!(cek.to_vec(), hex("a088555b4e0c45dcb65cdf4288a2f14e"));
    assert_eq!(nonce.to_vec(), hex("e21ffde6495727913faa7a0d"));
}

#[test]
fn test_messages_are_sealed_as_in_the_rfc() {
    let cek: [u8; 16] = hex("a088555b4e0c45dcb65cdf4288a2f14e").try_into().unwrap();
    let nonce: [u8; 12] = hex("e21ffde6495727913faa7a0d").try_into().unwrap();
    let mut record = b"When I grow up, I want to be a watermelon".to_vec();
    record.push(2);
    assert_eq!(
        seal(&cek, nonce, record).unwrap(),
        hex(
            "f297de5b429bba7153d3a4ae0caa091fd425f3b4b5414add8ab37a19c1bbb05cf5cb5b2a2e0562d558635641ec52812c6c8ff42e95ccb86be7cd"
        )
    );
    let salt: [u8; 16] = hex(SALT).try_into().unwrap();
    assert_eq!(
        header(&salt, &hex(AS_PUBLIC)).unwrap(),
        hex(&format!("{SALT}000010004104{}", &AS_PUBLIC[2..]))
    );
}

#[test]
fn test_a_push_carries_nothing() {
    let endpoint = PushEndpoint {
        url: "https://push.example/up/abc".to_owned(),
        key: hex(UA_PUBLIC),
        auth: hex(AUTH),
    };
    let body = body(&endpoint).unwrap();
    // 86-byte header, the encrypted record delimiter and a 16-byte AEAD tag.
    assert_eq!(body.len(), 86 + 1 + 16);
    assert_eq!(body[16..21], [0, 0, 0x10, 0, 65]);
    assert_eq!(body[21], 4);
}

fn friend(name: &str, pk: PublicKey) -> FriendInfo {
    FriendInfo {
        name: name.to_owned(),
        public_key: Some(pk),
        status_message: String::new(),
        connection: Connection::Udp,
        is_typing: false,
        last_online: None,
    }
}

fn settled(model: &mut Model, msg: Msg) -> Vec<Cmd> {
    let mut cmds = update(model, msg);
    cmds.extend(update(model, Msg::System(SystemEvent::Tick)));
    cmds
}

fn from(model: &mut Model, pk: PublicKey, message: SessionMessage) -> Vec<Cmd> {
    settled(model, Msg::Tox(ToxEvent::SyncMessage(pk, message.encode())))
}

fn wakes(cmds: &[Cmd]) -> Vec<Wake> {
    cmds.iter()
        .flat_map(|cmd| match cmd {
            Cmd::IO(IOAction::Wake(wakes)) => wakes.clone(),
            _ => Vec::new(),
        })
        .collect()
}

fn from_bob(model: &mut Model, text: &str) -> Vec<Cmd> {
    settled(
        model,
        Msg::Tox(ToxEvent::Message(
            BOB,
            MessageType::Normal,
            text.as_bytes().to_vec(),
        )),
    )
}

#[test]
fn test_devices_away_are_woken() {
    let domain = DomainState::new(
        Address([0u8; 38]),
        "Me".to_owned(),
        String::new(),
        UserStatus::None,
    );
    let mut model = Model::new(domain, Config::default(), Config::default(), UiState::new());
    for (name, pk) in [("Device", DEVICE), ("Bob", BOB)] {
        model.domain.friends.insert(pk, friend(name, pk));
    }
    handle_command(&mut model, "/device allow 01010101");
    let hello = SessionMessage::hello(Features::ACCOUNT_SYNC);
    from(&mut model, DEVICE, hello.clone());

    let account = GraphId::account(&ME);
    let endpoint = PushEndpoint {
        url: "https://push.example/up/abc".to_owned(),
        key: hex(UA_PUBLIC),
        auth: hex(AUTH),
    };
    let push = |device: PublicKey, url: &str| Content::PushEndpoint {
        device,
        url: url.to_owned(),
        key: endpoint.key.clone(),
        auth: endpoint.auth.clone(),
    };
    let mut device = EventStore::default();

    // Check that a device can't say where to wake another.
    let (other, bytes) =
        device.create(account, DEVICE, 0, push(BOB, "https://push.example/up/bob"));
    from(&mut model, DEVICE, SessionMessage::Events(vec![bytes]));
    assert!(model.events.get(&other).is_none());

    let mut device = EventStore::default();
    let (recorded, bytes) = device.create(account, DEVICE, 0, push(DEVICE, &endpoint.url));
    from(&mut model, DEVICE, SessionMessage::Events(vec![bytes]));
    assert!(model.events.get(&recorded).is_some());
    assert_eq!(model.account.push_endpoints.get(&DEVICE), Some(&endpoint));

    // A device in session gets the message there.
    assert!(wakes(&from_bob(&mut model, "hi")).is_empty());

    settled(
        &mut model,
        Msg::Tox(ToxEvent::FriendStatus(DEVICE, Connection::None)),
    );
    let woken = wakes(&from_bob(&mut model, "are you there?"));
    assert_eq!(
        woken,
        vec![Wake {
            endpoint: endpoint.clone(),
        }]
    );

    // An empty URL takes the endpoint back.
    from(&mut model, DEVICE, hello);
    let (_, bytes) = device.create(account, DEVICE, 0, push(DEVICE, ""));
    from(&mut model, DEVICE, SessionMessage::Events(vec![bytes]));
    settled(
        &mut model,
        Msg::Tox(ToxEvent::FriendStatus(DEVICE, Connection::None)),
    );
    assert!(wakes(&from_bob(&mut model, "never mind")).is_empty());
}
