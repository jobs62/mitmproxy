{
  description = "mitmproxy-rs: HTTP/HTTPS intercepting proxy (hyper, tokio, rustls, rcgen)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };

        mitmproxy = pkgs.rustPlatform.buildRustPackage {
          pname = "mitmproxy";
          version = "0.1.0";
          src = ./.;
          cargoLock.lockFile = ./Cargo.lock;
          # aws-lc-sys compiles C.
          nativeBuildInputs = with pkgs; [ cmake perl pkg-config ];
          # nixpkgs' cargo setup hook force-exports AWS_LC_SYS_USE_SYSTEM=1
          # (for its own packaged aws-lc-rs); we build aws-lc-sys from source.
          preBuild = "unset AWS_LC_SYS_USE_SYSTEM";
        };

        docker = pkgs.dockerTools.buildLayeredImage {
          name = "mitmproxy";
          tag = "latest";
          contents = [ mitmproxy pkgs.cacert ];
          config = {
            Entrypoint = [ "${mitmproxy}/bin/mitmproxy" ];
            Cmd = [ "/data/config.yaml" ];
            WorkingDir = "/data";
            ExposedPorts = { "3000/tcp" = { }; };
            Volumes = { "/data" = { }; };
          };
        };
      in {
        packages = {
          inherit docker;
          default = mitmproxy;
        };

        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            rustfmt
            clippy
            pkg-config
            gcc
            curl # for poking the proxy
            python3 # echo server for tests
          ];
        };
      });
}
