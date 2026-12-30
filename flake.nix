{
  description = "Project-specific NixOS sandboxes for coding agents";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
    in
    {
      formatter.${system} = pkgs.nixfmt;

      devShells.${system}.default = pkgs.mkShellNoCC {
        packages = [
          pkgs.git
          pkgs.nixfmt
        ];
      };

      checks.${system}.format = pkgs.runCommand "check-nix-format" { } ''
        ${pkgs.nixfmt}/bin/nixfmt --check ${./flake.nix}
        touch "$out"
      '';
    };
}
