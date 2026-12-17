# The tools that build.sh needs. -Zbuild-std builds the std for Android from
# the source of the pinned Rust. `--arg c-toxcore PATH` takes a checkout with
# other/android.
{
  c-toxcore ? builtins.fetchGit {
    url = "https://github.com/TokTok/c-toxcore";
    rev = "844cd6156236b66ee65f0a3ecea46502b1d31474";
    submodules = true;
  },
}:
let
  android = import ((c-toxcore.outPath or c-toxcore) + "/other/android") {
    abis = [ "arm64-v8a" "x86_64" ];
  };
  inherit (android) pkgs;
in
android.shell {
  platformVersions = [ "35" ];
  buildToolsVersions = [ "35.0.0" ];
  packages = with pkgs; [
    cargo
    rustc
    gradle
    pkg-config-unwrapped
    python3
  ];
  env = {
    LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";
    # -Zbuild-std is unstable, and finds the std source here.
    RUSTC_BOOTSTRAP = "1";
    __CARGO_TESTS_ONLY_SRC_ROOT = "${pkgs.rustPlatform.rustLibSrc}";
    CARGO_HOME = "${builtins.getEnv "HOME"}/.cache/rtox-android/cargo";
    # Keep the host assembler, linker and nm out of the NDK builds.
    shellHook = "unset AS LD NM";
  };
}
