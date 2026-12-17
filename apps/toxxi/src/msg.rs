/// A message for toxxi. The input comes from the terminal.
pub type Msg = tox_client::msg::Msg<crossterm::event::Event>;
