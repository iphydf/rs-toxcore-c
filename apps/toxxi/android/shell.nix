# The tools build-native.sh and Gradle need, on NixOS, with libclang for
# tox-sys' bindgen. rustup needs a toolchain first:
#   nix-shell --run 'rustup default stable && rustup target add aarch64-linux-android'
let
  nixpkgs = builtins.fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/9fbb54b33e91ee4ca368e35a78e0613c720600b3.tar.gz";
    sha256 = "sha256:0q7588a893rijgzwpcba5q72cjzmha4pgi6aaghipp2aj8872pki";
  };
  pkgs = import nixpkgs {
    system = "x86_64-linux";
    config = {
      allowUnfree = true;
      android_sdk.accept_license = true;
    };
  };
  android = pkgs.androidenv.composeAndroidPackages {
    platformVersions = [ "35" "36" ];
    buildToolsVersions = [ "35.0.0" ];
    includeNDK = true;
    ndkVersions = [ "27.0.12077973" ];
  };
  sdk = "${android.androidsdk}/libexec/android-sdk";
  home = builtins.getEnv "HOME";
in
pkgs.mkShell {
  packages = with pkgs; [
    android.androidsdk jdk17 gradle cmake ninja nasm perl pkg-config-unwrapped gnumake curl xz which file rustup
  ];
  ANDROID_HOME = sdk;
  ANDROID_SDK_ROOT = sdk;
  ANDROID_NDK_HOME = "${sdk}/ndk/27.0.12077973";
  JAVA_HOME = pkgs.jdk17.home;
  LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";
  RUSTUP_HOME = "${home}/.cache/toxxi-android/rustup";
  CARGO_HOME = "${home}/.cache/toxxi-android/cargo";
  # Keep the host assembler, linker and nm out of the NDK builds.
  shellHook = "unset AS LD NM";
  # Gradle's own aapt2 is a generic Linux binary that NixOS can't run.
  GRADLE_OPTS = "-Dorg.gradle.project.android.aapt2FromMavenOverride=${sdk}/build-tools/35.0.0/aapt2";
}
