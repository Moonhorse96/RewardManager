# RewardManager

A small DLL mod for **Elden Ring Nightreign** multiplayer (played with Seamless Co-op). It changes who gets rewards:

* **Enemy runes** go only to the players who actually took part in the fight (default: at least 10% of the enemy's max HP dealt).
* **Enemy Dormant Power drops** work the same way, so nobody collects a drop for a fight they were not in.
* **PvP drop:** when a player dies, they drops a Dormant Power for the players who hit them (a hit counts if it did at least 14 damage and happened within 60 seconds before the death). The killing blow itself does not matter. Nobody drops loot during Night fights.
* **Minimap:** other players' icons are hidden on the minimap. Their placed pins and your own marker stay visible.

Everything is configurable in `RewardManager.ini`, and the mod can be switched off completely with `EnableHooks=0`.

## Compatibility

* It is made for Seamless Co-op sessions and was tested **only** in that setup, together with Nightreign 6 Player Fixes. How it behaves without them is untested.
* It does not contain or link any code from Seamless Co-op or from other mods. It works directly on the game's memory, so it needs the **exact game version** it was made for (see below).
* Everyone in the session should install it with the same `RewardManager.ini`: each game decides what its own player receives, and the host spawns the PvP drop.
* The PvP drop needs an item lot row (default `PvpDropLot=6120220`) to exist in the game's param data. This repository does **not** ship any param or game files; your regulation/mod must contain that row, or the PvP drop is empty.

## Installation

1. Put `RewardManager.dll` and `RewardManager.ini` in the same folder.
2. Load the DLL the same way you load other DLL mods in your setup (for example through the mod loader you already use for Seamless Co-op).
3. Start the game. `RewardManager.log` appears next to the DLL. Its first lines say which version loaded, whether the settings file was found, and whether the game version is supported.

If `RewardManager.ini` is missing or has no `EnableHooks` line, a warning window appears and the mod stays off.

## Supported game version and updates

The mod only works with the Nightreign version it was made for (`nightreign.exe` with `SizeOfImage 0x7C5D600` and `TimeDateStamp 0x69E0DC2A`). After a game update it recognises the new version, does nothing (the game runs as if the mod was not installed) and writes the reason into the log. In that case wait for an updated release.

## Known limitations

* Only one game build is supported at a time.
* This DLL will not enable PVP. You'll have to implement it through other means. It is merely meant to balance Dormant Powers and other rewards.
* Seamless Co-op is buggy and can produce bugs unrelated to this mod, but they may appear to be a malfunction of this mod's design.
* For the PvP drop, poison/bleed damage and hits below `PvpMinDamage` do not count as taking part.
* Bleed, Frost, Restage and Iron Eye Mark pop do not count towards your own share of damage dealt.
* A player who is downed (0 HP) does not receive the PvP drop copy while downed.
* Lobbies larger than 6 players are untested.

## Reporting a bug

Set `LogLevel=2` in `RewardManager.ini`, reproduce the problem, and attach `RewardManager.log` (from the host and from the affected player if you can). The log contains your Windows folder path; remove your user name before posting it publicly.

## Building

Needs Visual Studio (Community is enough) with the "Desktop development with C++" workload.

1. Clone the repository. [MinHook](https://github.com/TsudaKageyu/minhook) must be in `third\\\_party/minhook` (the `include` and `src` folders and its `LICENSE.txt`).
2. Open `RewardManager.slnx` (or run `msbuild RewardManager.vcxproj /p:Configuration=Release /p:Platform=x64`).
3. The DLL is written to `build/RewardManager.dll`.

## Checking a release

The release files are built by GitHub Actions from the public source, so the build log is public. Each release also lists the SHA-256 of `RewardManager.dll`:

```powershell
Get-FileHash RewardManager.dll -Algorithm SHA256
```

The build also creates an artifact attestation. With the GitHub CLI you can check that the DLL was built from this repository: `gh attestation verify RewardManager.dll --repo Moonhorse96/RewardManager

Antivirus programs sometimes flag mods that change another program's memory, even when they are harmless. This mod does exactly that by design (it patches the game in memory), so a false positive is possible. The source is here for you to read, and you can build the DLL yourself.

## Credits and license

* This project is released under the MIT License (see `LICENSE`).
* It uses [MinHook](https://github.com/TsudaKageyu/minhook) by Tsuda Kageyu (BSD 2-Clause, see `third\\\_party/minhook/LICENSE.txt`).
* Made to be used with Seamless Co-op and Nightreign 6 Player Fixes, they belong to their authors, are not included here, and this project is not affiliated with them.
* https://www.nexusmods.com/eldenringnightreign/mods/3
* https://www.nexusmods.com/eldenringnightreign/mods/596

## Disclaimer

This is an unofficial fan project and is not affiliated with or endorsed by FromSoftware or Bandai Namco. Use it at your own risk. It is meant for Seamless Co-op sessions with the game's online anti-cheat off. Do not use it with the anti-cheat running; modifying the game that way can get an account banned.

## About how this was made

All of the code was written with the help of an AI assistant (Claude, by Anthropic). Everything was tested in the game with up to 6 players. The code is open so anyone can read, check and improve it.

