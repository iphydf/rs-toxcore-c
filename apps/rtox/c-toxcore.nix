# Build c-toxcore from `src`, a checkout with the API of the Rust bindings.
{ src, stdenv, cmake, pkg-config, libsodium, libopus, libvpx }:
stdenv.mkDerivation {
  pname = "c-toxcore";
  version = "checkout";
  inherit src;
  nativeBuildInputs = [ cmake pkg-config ];
  buildInputs = [ libsodium libopus libvpx ];
  cmakeFlags = [
    "-DUNITTEST=OFF"
    "-DDHT_BOOTSTRAP=OFF"
    "-DBOOTSTRAP_DAEMON=OFF"
    "-DMUST_BUILD_TOXAV=ON"
    # The bindings include tox_event.h and tox_events.h.
    "-DEXPERIMENTAL_API=ON"
    # Set relative install paths expected by toxcore.pc.
    "-DCMAKE_INSTALL_LIBDIR=lib"
    "-DCMAKE_INSTALL_INCLUDEDIR=include"
  ];
}
