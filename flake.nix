{
  description = "odin-fuzz: automated integration and invariant testing for Odin applications on macOS";

  inputs = {
    nix-deps.url = "github:IgneousRed/nix-deps/0d2b4c7d450a71fed63451317389c0278f60bd01";
    nixpkgs.follows = "nix-deps/nixpkgs";
  };

  outputs = { self, nix-deps, nixpkgs }:
    let
      supportedSystems = [ "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
      projectVersion = nixpkgs.lib.strings.trim (builtins.readFile ./VERSION);

      cleanSrc = nixpkgs.lib.fileset.toSource {
        root = ./.;
        fileset = nixpkgs.lib.fileset.unions [
          ./odin-fuzz
          ./tool/odin_fuzz.py
          ./src
          ./VERSION
          ./LICENSE
          ./GUIDE.md
          ./README.md
        ];
      };

      mkOdinFuzz =
        {
          pkgs,
          odin,
          llvmPackages,
          python3 ? pkgs.python315,
          src ? cleanSrc,
          version ? projectVersion,
          patches ? [ ],
        }:
        pkgs.callPackage ./nix/package.nix {
          inherit
            odin
            llvmPackages
            python3
            src
            version
            patches
            ;
        };

      mkContext =
        system:
        let
          pkgs = nix-deps.lib.pkgs.${system};
          toolchain = nix-deps.lib.toolchain.${system};
          odinFuzzPkg = mkOdinFuzz {
            inherit pkgs;
            inherit (toolchain) odin llvmPackages;
            python3 = toolchain.python;
          };
        in
        {
          inherit
            pkgs
            toolchain
            odinFuzzPkg
            ;
        };
    in
    {
      lib = {
        inherit mkOdinFuzz;
      };

      packages = forAllSystems (
        system:
        let
          ctx = mkContext system;
          envManifest = ctx.pkgs.writeTextDir "share/project-environment.json" (
            builtins.toJSON {
              schema = 1;
              variables = {
                ODIN = "${ctx.toolchain.odin}/bin/odin";
                ODIN_ROOT = "${ctx.toolchain.odin}/share";
              };
              unset = [ ];
            }
          );
          devPackages = [
            ctx.toolchain.odin
            ctx.toolchain.llvmPackages.clang
            ctx.toolchain.llvmPackages.llvm
            ctx.toolchain.python
            nix-deps.packages.${system}.check-deps
            nix-deps.packages.${system}.check-publication
            envManifest
          ];
        in
        {
          default = ctx.odinFuzzPkg;
          odin-fuzz = ctx.odinFuzzPkg;
          dev-environment = ctx.pkgs.buildEnv {
            name = "odin-fuzz-dev-environment";
            paths = devPackages;
            pathsToLink = [
              "/bin"
              "/share"
            ];
          };
        }
      );

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.odin-fuzz}/bin/odin-fuzz";
        };
        odin-fuzz = {
          type = "app";
          program = "${self.packages.${system}.odin-fuzz}/bin/odin-fuzz";
        };
      });

      devShells = forAllSystems (
        system:
        let
          ctx = mkContext system;
        in
        {
          default = ctx.pkgs.mkShellNoCC {
            packages = [
              ctx.toolchain.odin
              ctx.toolchain.llvmPackages.clang
              ctx.toolchain.llvmPackages.llvm
              ctx.toolchain.python
              nix-deps.packages.${system}.check-deps
              nix-deps.packages.${system}.check-publication
            ];
            ODIN = "${ctx.toolchain.odin}/bin/odin";
            ODIN_ROOT = "${ctx.toolchain.odin}/share";
          };
        }
      );
    };
}
