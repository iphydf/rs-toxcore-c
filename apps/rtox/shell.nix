# The shell for rTox on the desktop. Run it with `cargo run -p rtox`.
# `--arg c-toxcore PATH` takes a checkout with the API of the Rust bindings.
{
  c-toxcore ? builtins.fetchGit {
    url = "https://github.com/TokTok/c-toxcore";
    rev = "844cd6156236b66ee65f0a3ecea46502b1d31474";
    submodules = true;
  },
}:
let
  nixpkgs = builtins.fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/9fbb54b33e91ee4ca368e35a78e0613c720600b3.tar.gz";
    sha256 = "sha256:0q7588a893rijgzwpcba5q72cjzmha4pgi6aaghipp2aj8872pki";
  };
  pkgs = import nixpkgs { };
  toxcore = pkgs.callPackage ./c-toxcore.nix { src = c-toxcore; };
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
  buildInputs = [ toxcore ] ++ runtime;
  LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath runtime;
  # Mesa's software Vulkan is there for machines without a GPU driver. A GPU
  # comes first where there is one.
  shellHook = ''
    export XDG_DATA_DIRS="''${XDG_DATA_DIRS:-/usr/local/share:/usr/share}:${pkgs.mesa}/share"
  '';
  CARGO_HOME = "${builtins.getEnv "HOME"}/.cache/rtox-cargo";
}
