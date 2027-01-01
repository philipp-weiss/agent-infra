# Used in a fresh private directory with the project's lock and public identities.
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  inputs.agenix.url = "github:ryantm/agenix";
  inputs.agenix.inputs.nixpkgs.follows = "nixpkgs";
  inputs.agenix-rekey.url = "github:oddlama/agenix-rekey";
  inputs.agenix-rekey.inputs.nixpkgs.follows = "nixpkgs";
  outputs =
    {
      self,
      nixpkgs,
      agenix,
      agenix-rekey,
      ...
    }:
    let
      system = "x86_64-linux";
      target = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          agenix.nixosModules.default
          agenix-rekey.nixosModules.default
          ({ pkgs, ... }: {
            networking.hostName = "enrollment";
            system.stateVersion = "26.11";
            age.rekey = {
              storageMode = "local";
              localStorageDir = ./out;
              hostPubkey = nixpkgs.lib.trim (builtins.readFile ./recipient.pub);
              masterIdentities = [
                {
                  identity = ./yubikey-identity.pub;
                  pubkey = nixpkgs.lib.trim (builtins.readFile ./yubikey-recipient.pub);
                }
              ];
              agePlugins = [ pkgs.age-plugin-yubikey ];
            };
            age.secrets.headscale-enrollment.rekeyFile = ./master.age;
          })
        ];
      };
    in
    {
      agenix-rekey = agenix-rekey.configure {
        userFlake = self;
        nixosConfigurations.enrollment = target;
        systems = [ system ];
      };
    };
}
