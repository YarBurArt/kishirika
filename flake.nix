{
  description = "This tool checks the practical functionality of linux kernel exploits & hardening";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    {
      self,
      nixpkgs,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.buildGoModule {
            pname = "kishirika";
            version = "0.1.0"; # same as main.toolVersion
            src = ./.;
            vendorHash = "sha256-uwBJAqN4sIepiiJf9lCDumLqfKJEowQO2tOiSWD3Fig=";
            meta = {
              description = "This tool checks the practical functionality of linux kernel exploits & hardening";
              homepage = "https://github.com/YarBurArt/kishirika";
              license = pkgs.lib.licenses.mit;
              mainProgram = "kishirika";
              platforms = pkgs.lib.platforms.linux;
            };
          };
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            # vng needs QEMU and a guest toolchain.
            packages = [
              pkgs.go
              pkgs.virtme-ng
              pkgs.qemu
              pkgs.git
              pkgs.gcc
            ];
          };
        }
      );
    };
}
