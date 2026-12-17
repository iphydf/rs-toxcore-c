# The shell for rTox on the desktop. Run it with `cargo run -p rtox`.
# `--arg c-toxcore PATH` takes a checkout with the API of the Rust bindings.
{
  c-toxcore ? builtins.fetchGit {
    url = "https://github.com/iphydf/c-toxcore";
    ref = "refs/heads/array-params";
    submodules = true;
  },
}:
let
  inherit (import ((c-toxcore.outPath or c-toxcore) + "/other/android") { }) pkgs toxcore-desktop;
  runtime = with pkgs; [
    alsa-lib
    vulkan-loader
    mesa
    libxkbcommon
    wayland
    libx11
    libxcursor
    libxi
    libxrandr
  ];
in
pkgs.mkShell {
  nativeBuildInputs = with pkgs; [
    cargo
    rustc
    clippy
    rustfmt
    pkg-config
    rustPlatform.bindgenHook
  ];
  buildInputs = [ toxcore-desktop ] ++ runtime;
  LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath runtime;
  # Mesa's software Vulkan is there for machines without a GPU driver. A GPU
  # comes first where there is one.
  shellHook = ''
    export XDG_DATA_DIRS="''${XDG_DATA_DIRS:-/usr/local/share:/usr/share}:${pkgs.mesa}/share"
  '';
  CARGO_HOME = "${builtins.getEnv "HOME"}/.cache/rtox-cargo";
}
