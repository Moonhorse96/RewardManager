// RewardManager for Elden Ring Nightreign (with Seamless Co-op)
// (formerly "ParticipationRunes")
//
// Idea: each game pays runes to its OWN local player when an enemy dies. This DLL remembers which
// enemies the local player damaged, and when the reward for an enemy is about to be paid it checks
// that list. Shadow mode only logs what it WOULD do. Block mode sets the reward to 0 for enemies
// the local player never hit.
//
// Addresses (RVA from nightreign.exe base, found with Ghidra + Cheat Engine, game version of 2026-11):
//   ApplyHit   0x43BE60  void(target damage module, attacker character, hit data, ?, char, char)
//   GiveRunes  0x668380  int(player, float amount, enemy, ?)
//   AddRunes   0x2098C0  (only used here to check that the game code is decrypted / the right version)
//   WorldChrMan global 0x3C0F0A8 ; local player = *(WorldChrMan + 0x174E8)

#include <windows.h>
#include <intrin.h>
#include <atomic>
#include <cstddef>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>
#include "MinHook.h"

static const char* kVersion = "0.8.0";

namespace rva {
    constexpr uintptr_t ApplyHit       = 0x43BE60;
    constexpr uintptr_t GiveRunes      = 0x668380;
    constexpr uintptr_t AddRunes       = 0x2098C0;
    constexpr uintptr_t WorldChrManPtr = 0x3C0F0A8;
    constexpr uintptr_t GiveRunesRet   = 0x3DE805;  // return address inside EnemyRuneReward (the call to GiveRunes)
    constexpr uintptr_t EnemyDeathHandler = 0x3CD330;  // FUN_1403cd330(chr): death handler, also runs for players (first bytes are logged at start)
    constexpr uintptr_t DpSpawner      = 0x5769D0;  // FUN_1405769d0(mgr, chr, lotId, 0, p5, p6, p7, &pos): creates the Dormant Power groups from a lot (first bytes logged)
    constexpr uintptr_t EnemyDropFn    = 0x3DF550;  // FUN_1403df550: the enemy drop function that calls the spawner (first bytes logged)
    constexpr uintptr_t SpEffectCheck  = 0x508E20;  // FUN_140508e20(spEffectModule = *(chr+0x190), id) -> char: does the character have that special effect (first bytes logged)
    constexpr uintptr_t SessionGlobal  = 0x3C078D0;  // DAT_143c078d0: pointer to the session manager; *(+8) -> object whose int at +8 is the LOCAL player slot (1 = host), read by the spawner FUN_1405769d0 (UNVERIFIED as a host test until logs confirm)
    constexpr uintptr_t ItemMgrGlobal  = 0x3C10B68;  // global pointer to the item/map-item manager (first argument of the spawner)
    constexpr uintptr_t AddMapItem     = 0x57D0A0;  // FUN_14057d0a0(manager, entry): creates a map item (drop) entry; returns the node or 0
}
// Map item entry layout seen in the logs (dp_log): +0x58 dword = id whose low byte is the category
// (0x12 = drop of a killed enemy, 0x13 = chest, 0x14 = floor loot, 0x11 = item awarded after a pick),
// +0x60 qword = source handle (the killed enemy's handle for 0x12 entries; 0xFFFFFFFF in the low half = none).
constexpr uintptr_t kEntryIdOffset     = 0x58;
constexpr uintptr_t kEntrySourceOffset = 0x60;
// The entry id low NIBBLE is the category (1 awarded item, 2 kill drop, 3 chest, 4 floor loot). Bit 4 is always set and the
// bits above are a counter: on the host/solo machine the counter was always 0 (ids 0x11..0x14), on the friend's machine it
// rises (0x32, 0x52, 0x72, 0x92, 0xB2, 0xD2, 0xF2 for kill drops; 0x13, 0x33, 0x53 ... for chests). Comparing the whole
// byte with 0x12 therefore missed kill drops on that machine. We compare the nibble.
constexpr uint32_t  kKillDropCategoryNibble = 0x2;
// Choice drops (Dormant Powers) versus single loot: FUN_140572610 (the function that lists the choices for the pick
// dialog) only accepts nodes whose flags word has (flags & 0x180) != 0. The node keeps that word at node+0xCA, the entry
// at entry+0xAA (the creator compares both with the same bit field, and the same 0x20 shift holds for the id and the
// source). So (flags & 0x180) != 0 should mark a Dormant Power. UNVERIFIED: the DROP log lines print the flags word.
// MULTIPLAYER STRUCTURE (4-player logs, 2026-11-10): the HOST creates a kill drop group for each of 6 player slots, with the
// source = enemy handle + 0x64 * m (m = 1..6). Its OWN group is m = 1 and carries flags 0x5Axx; the groups for other slots
// carry 0x5Dxx / 0x5Fxx. Each CLIENT machine creates only ITS OWN group (observed m = 2, 3, 4 for three clients, flags 0x5Dxx or
// 0x5Fxx). In solo the single group has source = the enemy handle (m = 0) and flags 0x5Axx. So: the host may gate only the group
// with flags 0x5Axx; a client (Role=client) may gate every group it sees. Everything else must pass or other players lose theirs.
constexpr uint64_t kSlotStep = 0x64;
constexpr int      kSlotMax  = 6;
constexpr uint32_t kHostOwnFlagsHigh = 0x5A;
// Automatic role (Role=auto): the host creates its own 0x5Axx group FIRST and the groups of the other slots in the same tick
// (observed in ~30 kills); a client never sees a 0x5Axx group. So a group that is not 0x5Axx and arrives within kBurstMs after
// a 0x5Axx group belongs to another slot (PASS); with no 0x5Axx group for kHostMemoryMs it is a client's own (gate); anything in
// between is ambiguous and passes (fail open).
constexpr ULONGLONG kBurstMs = 3000ULL;
constexpr ULONGLONG kHostMemoryMs = 600000ULL;
// Max HP lives in the HP module: [[chr+0x1B8]] -> +0x144 (current HP +0x140). Used for the damage share (fail open if unreadable).
constexpr uintptr_t kHpHolderOffset = 0x1B8;
constexpr uintptr_t kMaxHpOffset = 0x144;
constexpr uintptr_t kEntryFlagsOffset = 0xAA;
constexpr uint32_t  kChoiceFlagMask   = 0x180;
constexpr uintptr_t kExpectedImageSize = 0x7C5D600;
constexpr uintptr_t kMainPlayerOffset = 0x174E8;
constexpr uintptr_t kHitDamageOffset  = 0x280;
constexpr uintptr_t kLastHitByOffset  = 0x1A0;   // handle of the last attacker, stored by ApplyHit on normal hits (inferred, Checkpoint 4)
constexpr uintptr_t kKillingBlowOffset = 0x198;  // handle of the attacker whose hit took HP to 0 (inferred, Checkpoint 4)
static uint64_t g_imageSize = 0x7C5D600;

// ---------------------------------------------------------------- config
struct Config {
    bool enableHooks = false;
    bool block = false;          // false = shadow mode
    int  logLevel = 1;           // 0 off, 1 key events (default: start-up, role, map patches, deaths, PvP drops, rewards), 2 = also every hit and every drop entry (debugging), 3 = also diagnostics
    int  minDamage = 0;          // a hit counts if its damage is >= this (0 = every hit counts)
    int  expireSeconds = 900;    // forget a hit enemy after this long
    std::string applyHitBytes;   // expected first bytes of ApplyHit, e.g. "48 89 5C 24 08"
    bool countAllies = false;    // hits by characters on the local player's team (summons, converted enemies) count as the player's hits
    int  teamOffset = 0x1D8;     // offset in the character struct of the team value (two 4-byte fields: +0 and +4)
    bool diagDeep = false;       // LogLevel 3 only: memory scans and byte dumps per new attacker (measured at 0.4-0.55 s each: causes hitches)
    int  ownerOffset = 0xB8;     // offset of the "owned by the local machine's player" value (5 for own summons, -2 otherwise)
    int  ownerValue = 5;         // value that marks an own summon; -1 = do not check (team only)
    int  dropMode = 0;           // kill drops (Dormant Powers, special enemy loot): 0 off, 1 shadow (log only), 2 block
    bool dropTestBlockAll = false; // TEST ONLY (needs DropMode=block): skip EVERY kill drop, to check the skip path is safe
    int  role = 2;               // 0 = host/solo (gate only the 0x5Axx group), 1 = client (gate every group), 2 = auto
    int  runeMinShare = 10;      // percent of the enemy's max HP needed for its rune reward (default 10; 0 = off, any hit is enough)
    bool playerDeathLog = false; // log when a player's HP reaches 0 after a hit (observation only, for the planned PvP drop)
    bool dropStackTrace = false; // log the return addresses on the stack when a kill drop entry is created (to find who creates drops)
    int  dropMinShare = 0;       // percent of the enemy's max HP the player (with allies) must have dealt for a Dormant Power drop (0 = off)
    int  finalMarkerState = 0;   // PvP shadow: "State Info" value of the boss-fight SpEffect (627 = row 102120); 0 = marker probe off
    int  pvpWindowSeconds = 60;  // PvP shadow: a hit on a player victim counts as participation if it was at most this many seconds before his death
    int  pvpMode = 0;            // PvpDropMode: 0 off, 1 shadow (log only), 2 live (host spawns the player-death drop, every machine gates its own entry)
    int  pvpMinDamage = 1;       // hits on PLAYER victims below this damage are not recorded as participation (dmg=0 = team-type pulse)
    bool pvpDropForceKeep = false; // TEST ONLY: the client gate keeps every player-death entry
    int  pvpSpawnP5 = 0;         // spawner arg p5 (flags bit 6). Real vanilla Castle Troll call: 0
    int  pvpSpawnP6 = 0;         // spawner arg p6 (1 = skip the validity check FUN_1403d3fe0). Real vanilla call: 0
    int  pvpSpawnP7 = 0;         // spawner arg p7 (0 = position from the chr). Real vanilla call: 0
    std::string iniPath;         // full path of the ini the DLL looked for
    bool iniFound = false;       // the file exists
    bool iniHasEnableHooks = false; // it contains [Settings] EnableHooks (otherwise every value is a default)
    int  pvpClientSlotOffset = 0;   // 0 = auto (learned value, else from entry flags); 1..6 = force
    bool mapSkipMarkerUpdate = true;   // minimap hiding: also remove the single call to the per-marker update function (needed in the verified stack)
    bool hideRemoteMapMarkers = true; // hide other players' icons on the minimap (3 call patches, build-gated, fail closed)
    bool pvpClientSourceFix = true;  // client only: write a synthetic source into kept PvP entries that arrive without one (gives clients the 3-choice pick screen); set 0 to disable
    int  pvpDropLot = 6120220;   // ItemLotParam_enemy row spawned for a dead player (custom copy of the Castle Troll lot)
    bool pvpDropShadow = false;  // PvP shadow: log "PVP-DROP WOULD SPAWN" lines and player-source drop entries. Nothing is spawned or gated.
    bool clientSkipHostSlot = false; // client only: skip the host's slot-1 group (second nibble 0xA) so only the own-slot group is kept (TEST)
    int  dropFilter = 1;         // 1 = only choice drops (Dormant Powers, flags & 0x180), 0 = every kill drop (also special enemy loot)
};
static Config g_cfg;
static HMODULE g_self = nullptr;
static uint32_t g_timeDateStamp = 0;   // PE TimeDateStamp of nightreign.exe (set when the module info is read)
static uintptr_t g_base = 0;
static std::string g_dir;        // folder of this DLL

// ---------------------------------------------------------------- logging
static FILE* g_log = nullptr;
static std::mutex g_logMx;
static ULONGLONG g_lastFlush = 0;

static void LogV(bool flushNow, const char* fmt, va_list ap) {
    if (!g_log) return;
    std::lock_guard<std::mutex> lk(g_logMx);
    ULONGLONG now = GetTickCount64();
    fprintf(g_log, "%8.3f ", now / 1000.0);
    vfprintf(g_log, fmt, ap);
    fputc('\n', g_log);
    if (flushNow || now - g_lastFlush > 2000) { fflush(g_log); g_lastFlush = now; }
}
static void LogNow(const char* fmt, ...) { va_list ap; va_start(ap, fmt); LogV(true, fmt, ap); va_end(ap); }
static void LogHit(const char* fmt, ...)  { if (g_cfg.logLevel < 2) return; va_list ap; va_start(ap, fmt); LogV(false, fmt, ap); va_end(ap); }
static void LogDetail(const char* fmt, ...) { if (g_cfg.logLevel < 2) return; va_list ap; va_start(ap, fmt); LogV(false, fmt, ap); va_end(ap); }   // per-event noise, only at LogLevel>=2
static void LogKill(const char* fmt, ...) { if (g_cfg.logLevel < 1) return; va_list ap; va_start(ap, fmt); LogV(true, fmt, ap); va_end(ap); }

// ---------------------------------------------------------------- safe memory access
static bool SafeRead(const void* src, void* dst, size_t n) {
    __try { memcpy(dst, src, n); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
template <class T> static bool Rd(uintptr_t addr, T& out) { return SafeRead((const void*)addr, &out, sizeof(T)); }

static std::string HexDump(uintptr_t addr, size_t n) {
    std::vector<uint8_t> buf(n);
    if (!SafeRead((const void*)addr, buf.data(), n)) return "<unreadable>";
    std::string s; char t[4];
    for (size_t i = 0; i < n; ++i) { snprintf(t, sizeof t, "%02X", buf[i]); if (i) s += ' '; s += t; }
    return s;
}
static bool ParseHex(const std::string& text, std::vector<uint8_t>& out) {
    out.clear();
    size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && (text[i] == ' ' || text[i] == ',' || text[i] == '\t')) ++i;
        if (i >= text.size()) break;
        char* end = nullptr;
        unsigned long v = strtoul(text.c_str() + i, &end, 16);
        if (end == text.c_str() + i || v > 0xFF) return false;
        out.push_back((uint8_t)v);
        i = end - text.c_str();
    }
    return !out.empty();
}
static bool BytesMatch(uintptr_t addr, const std::vector<uint8_t>& want) {
    std::vector<uint8_t> got(want.size());
    return SafeRead((const void*)addr, got.data(), got.size()) && memcmp(got.data(), want.data(), want.size()) == 0;
}

// ---------------------------------------------------------------- game helpers
static uintptr_t LocalPlayer() {
    uintptr_t wcm = 0, p = 0;
    if (!Rd(g_base + rva::WorldChrManPtr, wcm) || !wcm) return 0;
    if (!Rd(wcm + kMainPlayerOffset, p)) return 0;
    return p;
}

// enemies the local player has hit: handle -> tick of last hit
static std::mutex g_setMx;
static std::unordered_map<uint64_t, ULONGLONG> g_hit;
// enemies that were involved when their rune reward was paid: handle -> tick (kept ~2 minutes, so a drop that is
// created slightly AFTER the reward is still recognised)
static std::unordered_map<uint64_t, ULONGLONG> g_paid;
constexpr ULONGLONG kPaidKeepMs = 120000ULL;
// damage the local player (and allies, with CountAllies) dealt to each enemy, and the enemy's max HP seen at those hits
// A REAL player has a handle of class 10C0xxxx (the local player is FFFFFFFF10C00000, remotes ...01/02/03). Player-owned transformed forms
// (Executor ult, handle class 10E0xxxx) are NOT players: they die without the player dying. Drop sources are victim + 0x64*m (m <= 6), which
// keeps the class bits, so the same test works for sources.
static inline bool IsRealPlayerHandle(uint64_t h) { return (h & 0xFFFFFFFFFFFF0000ULL) == 0xFFFFFFFF10C00000ULL; }

struct DmgInfo { ULONGLONG tick = 0; uint64_t dmg = 0; int maxHp = 0; };
static std::unordered_map<uint64_t, DmgInfo> g_dmg;

static void PurgeExpired(ULONGLONG now) {            // caller holds g_setMx
    const ULONGLONG limit = (ULONGLONG)g_cfg.expireSeconds * 1000ULL;
    for (auto it = g_hit.begin(); it != g_hit.end();) {
        if (now - it->second > limit) it = g_hit.erase(it); else ++it;
    }
    for (auto it = g_dmg.begin(); it != g_dmg.end();) {
        if (now - it->second.tick > limit) it = g_dmg.erase(it); else ++it;
    }
}


// Is `attacker` one of the local player's own summons (or an enemy converted into one)?
// Evidence from logs 0.2.1 and 0.3.0 (solo, and two players on both machines):
//  - team fields (+0x1D8/+0x1DC) are 0x16 for the player, ALL summons (also the friend's summons seen on
//    this machine) and 0xFF for hostile enemies: team alone cannot tell my summons from a friend's.
//  - the value at +0xB8 is 5 for every summon owned by the machine's own player (7 samples on two machines,
//    converted enemies included) and -2 for the player, hostile enemies and a friend's summon seen from the
//    other machine (the same summon reads 5 on its owner's machine). Only one foreign summon sampled so far.
//  - another human player has the same class (vtable) as the local player and is excluded.
static bool IsAllyOf(uintptr_t local, uintptr_t attacker) {
    uint64_t lv = 0, av = 0;
    if (!Rd(local, lv) || !Rd(attacker, av) || lv == av) return false;
    uint32_t lt1 = 0, lt2 = 0, at1 = 0, at2 = 0;
    uintptr_t o = (uintptr_t)g_cfg.teamOffset;
    if (!Rd(local + o, lt1) || !Rd(local + o + 4, lt2) || !Rd(attacker + o, at1) || !Rd(attacker + o + 4, at2)) return false;
    if (lt1 == 0xFF || lt1 == 0xFFFFFFFFu) return false;
    if (lt1 != at1 || lt2 != at2) return false;
    if (g_cfg.ownerValue != -1) {
        uint32_t ov = 0;
        if (!Rd(attacker + (uintptr_t)g_cfg.ownerOffset, ov) || ov != (uint32_t)g_cfg.ownerValue) return false;
    }
    return true;
}

// ---------------------------------------------------------------- diagnostics (LogLevel 3 only)
// Purpose: find out who attacks enemies when it is NOT the local player (summons, converted enemies,
// bosses, hazards) and whether such an attacker holds a reference to its owner (the local player).
// Nothing here changes game behaviour; it only reads memory (SEH-protected) and writes log lines.
struct AttackerInfo { uintptr_t ptr = 0; uint64_t vtblRva = 0; uint64_t hits = 0; };
static std::mutex g_diagMx;
static std::unordered_map<uint64_t, AttackerInfo> g_attackers;       // attacker handle -> info
static std::set<std::pair<uint64_t, uint64_t>> g_pairSeen;           // (attacker handle, target handle) already logged
static int g_ownerScans = 0;
static int g_dumps = 0;
static uint64_t g_lastLocalHandle = 0;

static bool Plausible(uint64_t v) { return v >= 0x10000ULL && v < 0x00007FFFFFFFFFFFULL; }

static bool Readable(uintptr_t addr, size_t n) {                     // committed, readable, not a guard page
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof mbi)) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    DWORD p = mbi.Protect & 0xFF;
    bool ok = p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
              p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
    if (!ok) return false;
    return addr + n <= (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
}

// vtable pointer of an object, as an RVA when it lies inside the game module (identifies the class)
static uint64_t VtblRva(uintptr_t obj) {
    uint64_t vt = 0;
    if (!Rd(obj, vt)) return 0;
    if (vt >= g_base && vt < g_base + g_imageSize) return vt - g_base;
    return vt;                                                         // outside the module: raw pointer
}

static void DumpBytes(const char* label, uintptr_t addr, size_t n);

static void NoteLocal(uintptr_t local, uint64_t localHandle) {
    bool changed = false;
    { std::lock_guard<std::mutex> lk(g_diagMx); if (localHandle != g_lastLocalHandle) { g_lastLocalHandle = localHandle; changed = true; } }
    if (changed) {
        LogNow("DIAG local player ptr=%llX handle=%016llX", (unsigned long long)local, (unsigned long long)localHandle);
        if (local && g_cfg.diagDeep) DumpBytes("local-player", local, 0x300);
    }
}

// Searches a memory block (level 0) and the blocks it points to (level 1) for 8-byte values in `nd`.
// Used in both directions: does the attacker point at the local player, and does the local player
// point at the attacker? A hostile enemy is scanned the same way as the control.
struct Needle { uint64_t v; const char* name; };
static std::string ScanFor(uintptr_t base, size_t len0, size_t len1Start, size_t win1, const Needle* nd, int nn) {
    std::string found;
    char t[160];
    for (uintptr_t off = 0; off < len0 && found.size() < 900; off += 8) {
        uint64_t v = 0;
        if (!Rd(base + off, v)) break;
        for (int i = 0; i < nn; ++i)
            if (nd[i].v && v == nd[i].v) { snprintf(t, sizeof t, " +0x%X=%s", (unsigned)off, nd[i].name); found += t; }
    }
    for (uintptr_t off = 0; off < len1Start && found.size() < 900; off += 8) {
        uint64_t p = 0;
        if (!Rd(base + off, p) || !Plausible(p) || p == base) continue;
        bool isNeedle = false;
        for (int i = 0; i < nn; ++i) if (p == nd[i].v) isNeedle = true;
        if (isNeedle || !Readable((uintptr_t)p, win1)) continue;
        for (uintptr_t off2 = 0; off2 < win1; off2 += 8) {
            uint64_t v = 0;
            if (!Rd((uintptr_t)p + off2, v)) break;
            for (int i = 0; i < nn; ++i)
                if (nd[i].v && v == nd[i].v) { snprintf(t, sizeof t, " [+0x%X]->+0x%X=%s", (unsigned)off, (unsigned)off2, nd[i].name); found += t; }
        }
    }
    return found;
}

// Raw bytes of a character struct, to compare a summon / converted enemy / hostile enemy / the player
// offline and find fields (team, owner) that differ between friend and foe.
static void DumpBytes(const char* label, uintptr_t addr, size_t n) {
    for (size_t off = 0; off < n; off += 32)
        LogNow("DIAG DUMP %s +0x%03X: %s", label, (unsigned)off, HexDump(addr + off, 32).c_str());
}

// An ApplyHit whose attacker is not the local player.
static void DiagOtherHit(void* target, void* attacker, void* hitData, uintptr_t local) {
    uintptr_t tchr = 0; uint64_t thandle = 0;
    if (!Rd((uintptr_t)target + 8, tchr) || !tchr || !Rd(tchr + 8, thandle)) return;
    int dmg = 0;
    if (hitData) Rd((uintptr_t)hitData + kHitDamageOffset, dmg);
    uint64_t localHandle = 0;
    if (local) Rd(local + 8, localHandle);
    NoteLocal(local, localHandle);

    if (!attacker) {                                                   // e.g. environment / script damage
        bool first;
        { std::lock_guard<std::mutex> lk(g_diagMx); first = g_pairSeen.insert(std::pair<uint64_t, uint64_t>(0, thandle)).second; }
        if (first) LogNow("DIAG HIT-NOATTACKER target=%016llX dmg=%d", (unsigned long long)thandle, dmg);
        return;
    }
    uint64_t ahandle = 0;
    if (!Rd((uintptr_t)attacker + 8, ahandle)) { LogNow("DIAG HIT-OTHER attacker=%llX unreadable target=%016llX", (unsigned long long)(uintptr_t)attacker, (unsigned long long)thandle); return; }

    bool newAttacker = false, firstPair = false, doScan = false, doDump = false;
    uint64_t vtbl = 0;
    {
        std::lock_guard<std::mutex> lk(g_diagMx);
        if (g_attackers.size() > 4096) g_attackers.clear();
        AttackerInfo& ai = g_attackers[ahandle];
        if (!ai.ptr) { ai.ptr = (uintptr_t)attacker; ai.vtblRva = VtblRva((uintptr_t)attacker); newAttacker = true; }
        ai.hits++;
        vtbl = ai.vtblRva;
        if (g_pairSeen.size() < 5000) firstPair = g_pairSeen.insert(std::pair<uint64_t, uint64_t>(ahandle, thandle)).second;
        if (newAttacker && g_cfg.diagDeep && g_ownerScans < 200) { ++g_ownerScans; doScan = true; }
        if (newAttacker && g_cfg.diagDeep && g_dumps < 16) { ++g_dumps; doDump = true; }
    }
    if (newAttacker) {
        uint32_t t1 = 0, t2 = 0, l1 = 0, l2 = 0;
        bool okA = Rd((uintptr_t)attacker + g_cfg.teamOffset, t1) && Rd((uintptr_t)attacker + g_cfg.teamOffset + 4, t2);
        bool okL = local && Rd(local + g_cfg.teamOffset, l1) && Rd(local + g_cfg.teamOffset + 4, l2);
        bool player = local && vtbl == VtblRva(local);
        uint32_t ow = 0;
        Rd((uintptr_t)attacker + (uintptr_t)g_cfg.ownerOffset, ow);
        LogNow("DIAG ATTACKER new handle=%016llX ptr=%llX vtbl=+0x%llX class=%s team=%08X/%08X(%s) local-team=%08X/%08X(%s) owner-field=%08X ally=%s",
               (unsigned long long)ahandle, (unsigned long long)(uintptr_t)attacker, (unsigned long long)vtbl,
               player ? "PLAYER" : "npc", t1, t2, okA ? "ok" : "unreadable", l1, l2, okL ? "ok" : "unreadable", ow,
               (local && IsAllyOf(local, (uintptr_t)attacker)) ? "yes" : "no");
    }
    if (doDump) {
        char label[40];
        snprintf(label, sizeof label, "attacker %016llX", (unsigned long long)ahandle);
        DumpBytes(label, (uintptr_t)attacker, 0x300);
    }
    if (doScan) {
        const Needle fwd[2] = { { (uint64_t)local, "localPtr" }, { localHandle, "localHandle" } };
        const Needle rev[2] = { { (uint64_t)(uintptr_t)attacker, "attackerPtr" }, { ahandle, "attackerHandle" } };
        std::string f1 = ScanFor((uintptr_t)attacker, 0x800, 0x400, 0x200, fwd, 2);
        std::string f2 = local ? ScanFor(local, 0x1000, 0x800, 0x400, rev, 2) : std::string();
        std::string f3 = hitData ? ScanFor((uintptr_t)hitData, 0x400, 0, 0, fwd, 2) : std::string();
        LogNow("DIAG   scans for %016llX: attacker->player:%s | player->attacker:%s | hitdata->player:%s",
               (unsigned long long)ahandle, f1.empty() ? " none" : f1.c_str(), f2.empty() ? " none" : f2.c_str(), f3.empty() ? " none" : f3.c_str());
    }
    if (firstPair) LogNow("DIAG HIT-OTHER attacker=%016llX vtbl=+0x%llX target=%016llX dmg=%d", (unsigned long long)ahandle, (unsigned long long)vtbl, (unsigned long long)thandle, dmg);
}

// What the game recorded as the killer of an enemy at the moment its reward is paid.
static const char* Describe(uint64_t h, uint64_t localHandle, char* buf, size_t n) {
    if (h == 0 || h == ~0ULL) { snprintf(buf, n, "none"); return buf; }
    if (localHandle && h == localHandle) { snprintf(buf, n, "%016llX (YOU)", (unsigned long long)h); return buf; }
    std::lock_guard<std::mutex> lk(g_diagMx);
    auto it = g_attackers.find(h);
    if (it != g_attackers.end()) snprintf(buf, n, "%016llX (seen attacker, vtbl=+0x%llX, %llu hits)", (unsigned long long)h, (unsigned long long)it->second.vtblRva, (unsigned long long)it->second.hits);
    else snprintf(buf, n, "%016llX (never seen attacking)", (unsigned long long)h);
    return buf;
}
static void DiagKill(uintptr_t enemy, uint64_t handle) {
    uintptr_t local = LocalPlayer();
    uint64_t localHandle = 0;
    if (local) Rd(local + 8, localHandle);
    uint64_t lastHit = 0, blow = 0;
    Rd(enemy + kLastHitByOffset, lastHit);
    Rd(enemy + kKillingBlowOffset, blow);
    char a[160], b[160];
    LogNow("DIAG KILL enemy=%016llX killing-blow(+0x198)=%s last-hit(+0x1A0)=%s",
           (unsigned long long)handle, Describe(blow, localHandle, a, sizeof a), Describe(lastHit, localHandle, b, sizeof b));
}

static void RecordHit(void* target, void* attacker, void* hitData) {
    uintptr_t local = LocalPlayer();
    bool viaAlly = false;
    if (!local) return;
    if ((uintptr_t)attacker != local) {
        if (g_cfg.countAllies && attacker && IsAllyOf(local, (uintptr_t)attacker)) {
            viaAlly = true;
            if (g_cfg.logLevel >= 3) DiagOtherHit(target, attacker, hitData, local);   // keeps the attacker registered for DIAG KILL
        }
        else {
            if (g_cfg.logLevel >= 3) DiagOtherHit(target, attacker, hitData, local);
            return;
        }
    }
    uintptr_t owner = 0;
    if (!Rd((uintptr_t)target + 8, owner) || !owner || owner == local) return;
    uint64_t handle = 0;
    if (!Rd(owner + 8, handle)) return;
    int dmg = 0;
    if (hitData) Rd((uintptr_t)hitData + kHitDamageOffset, dmg);
    if (IsRealPlayerHandle(handle) && dmg < g_cfg.pvpMinDamage) {
        // Player victim: dmg=0 hits are the team-type pulses (not participation) and flood the log, so they are dropped silently.
        // Other small hits (e.g. dmg=13, source unknown) are logged once per damage value so they can be identified.
        if (dmg > 0) {
            static std::set<int> smallSeen;
            bool first;
            { std::lock_guard<std::mutex> lk(g_setMx); first = smallSeen.insert(dmg).second; }
            if (first) {
                uint64_t ah = 0; Rd((uintptr_t)attacker + 8, ah);
                LogNow("PVP small hit on a player ignored (below PvpMinDamage=%d): dmg=%d victim=%016llX attacker=%016llX (logged once per damage value)", g_cfg.pvpMinDamage, dmg, (unsigned long long)handle, (unsigned long long)ah);
            }
        }
        return;
    }
    if (dmg < g_cfg.minDamage) {
        LogHit("HIT ignored (damage %d < MinDamage %d) enemy=%016llX", dmg, g_cfg.minDamage, (unsigned long long)handle);
        return;
    }
    int maxHp = 0;
    {
        uintptr_t holder = 0, hpm = 0;
        if (Rd(owner + kHpHolderOffset, holder) && holder && Rd(holder, hpm) && hpm) Rd(hpm + kMaxHpOffset, maxHp);
    }
    ULONGLONG now = GetTickCount64();
    {
        std::lock_guard<std::mutex> lk(g_setMx);
        g_hit[handle] = now;
        DmgInfo& di = g_dmg[handle];
        di.tick = now;
        if (dmg > 0) di.dmg += (uint64_t)dmg;
        if (maxHp > di.maxHp) di.maxHp = maxHp;
        if (g_hit.size() > 256 || g_dmg.size() > 512) PurgeExpired(now);
    }
    if (viaAlly) {
        uint64_t ah = 0;
        Rd((uintptr_t)attacker + 8, ah);
        LogHit("ALLY HIT recorded enemy=%016llX dmg=%d ally=%016llX", (unsigned long long)handle, dmg, (unsigned long long)ah);
    } else {
        LogHit("HIT recorded enemy=%016llX dmg=%d", (unsigned long long)handle, dmg);
    }
}

// ---------------------------------------------------------------- hooks
using ApplyHit_t  = void(__fastcall*)(void*, void*, void*, void*, char, char);
using GiveRunes_t = int(__fastcall*)(void*, float, void*, uint64_t);
using AddMapItem_t = uintptr_t(__fastcall*)(void*, void*);
static ApplyHit_t  oApplyHit  = nullptr;
static GiveRunes_t oGiveRunes = nullptr;
static AddMapItem_t oAddMapItem = nullptr;

// Observation only (PlayerDeathLog=1): after a hit on a PLAYER (same class as the local player) whose current HP is 0 or less, log the
// victim and attacker handles once per victim per 5 s. Shows which machine sees a player go down and who hit him.
static const char* RoleTag();   // defined after the role statics (used by the PvP shadow log)
// Local player slot, exactly as the game's spawner FUN_1405769d0 reads it: *(int*)(*(qword*)(*(qword*)SessionGlobal + 8) + 8), clamped to >= 1.
// 1 = host (or solo), 2.. = client. Returns 0 if unreadable (then Role=auto stays fail-closed for spawning).
static int LocalSlot() {
    uintptr_t a = 0, b = 0; int idx = 0;
    if (!Rd(g_base + rva::SessionGlobal, a) || !a) return 0;
    if (!Rd(a + 8, b) || !b) return 0;
    if (!Rd(b + 8, idx)) return 0;
    if (idx < 1) idx = 1;
    return idx > 8 ? 0 : idx;
}
// Effective role: ini Role=host/client wins; Role=auto uses the local slot (1 -> host, >=2 -> client); 2 = still unknown.
static int EffectiveRole() {
    if (g_cfg.role != 2) return g_cfg.role;
    const int slot = LocalSlot();
    static volatile LONG s_lastSlot = -1;
    if (slot != (int)s_lastSlot) {
        s_lastSlot = slot;
        LogNow("ROLE auto: local slot=%d -> %s", slot, slot == 1 ? "host" : (slot >= 2 ? "client" : "unknown (fail-closed for spawning)"));
    }
    return slot == 1 ? 0 : (slot >= 2 ? 1 : 2);
}

// Marker probe (FinalMarkerState): does the LOCAL player have an active SpEffect whose State Info == FinalMarkerState?
// FUN_140508e20(*(chr+0x190), ushort) returns a byte; the upper bits of RAX are garbage, so only the low byte is read.
// The call is wrapped in SEH (a torn read of the effect list returns "err" instead of crashing). UNVERIFIED: whether it is safe to
// call from the ApplyHit worker thread (PLAYER-DOWN lines); it only reads the list.
typedef uint8_t (__fastcall *SpEffectCheck_t)(void* spEffectModule, uint16_t id);
static int CallSpEffectCheck(void* mod, uint16_t id) {
    __try { return (int)((SpEffectCheck_t)(g_base + rva::SpEffectCheck))(mod, id); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return -1; }
}
static int MarkerValue() {   // -2 probe off, -1 not readable, 0 no, 1 yes
    if (g_cfg.finalMarkerState <= 0) return -2;
    uintptr_t local = LocalPlayer(), mod = 0;
    if (!local || !Rd(local + 0x190, mod) || !mod) return -1;
    int r = CallSpEffectCheck((void*)mod, (uint16_t)g_cfg.finalMarkerState);
    return r < 0 ? -1 : ((r & 0xFF) != 0 ? 1 : 0);
}
static const char* MarkerSuffix(int v) { return v == 1 ? " marker=yes" : v == 0 ? " marker=no" : v == -1 ? " marker=err" : ""; }

static std::unordered_map<uint64_t, ULONGLONG> g_downLogged;
static void WallClock(char* b, size_t n) {   // local wall-clock time, to line the logs up with the players' notes
    SYSTEMTIME st; GetLocalTime(&st);
    snprintf(b, n, "%02d:%02d:%02d", (int)st.wHour, (int)st.wMinute, (int)st.wSecond);
}
static void LogPlayerDown(void* target, void* attacker) {
    uintptr_t local = LocalPlayer();
    uintptr_t chr = 0;
    if (!local || !Rd((uintptr_t)target + 8, chr) || !chr) return;
    uint64_t c1 = 0, c0 = 0;
    if (!Rd(chr, c1) || !Rd(local, c0) || c1 != c0) return;                 // not a player
    uintptr_t holder = 0, hpm = 0;
    int hp = 1;
    if (!Rd(chr + kHpHolderOffset, holder) || !holder || !Rd(holder, hpm) || !hpm || !Rd(hpm + 0x140, hp)) return;
    if (hp > 0) return;
    uint64_t victim = 0, att = 0;
    Rd(chr + 8, victim);
    if (!IsRealPlayerHandle(victim)) return;                                  // transformed forms (10E0xxxx) are not players
    if (attacker) Rd((uintptr_t)attacker + 8, att);
    ULONGLONG now = GetTickCount64();
    {
        std::lock_guard<std::mutex> lk(g_setMx);
        auto it = g_downLogged.find(victim);
        if (it != g_downLogged.end() && now - it->second < 5000) return;
        g_downLogged[victim] = now;
        if (g_downLogged.size() > 64) g_downLogged.clear();
    }
    char wc[16]; WallClock(wc, sizeof wc);
    LogNow("PLAYER-DOWN victim=%016llX%s attacker=%016llX%s hp=%d wall=%s%s", (unsigned long long)victim, chr == local ? " (you)" : "",
           (unsigned long long)att, ((uintptr_t)attacker == local) ? " (you)" : "", hp, wc, MarkerSuffix(MarkerValue()));
}

// Observation only (PlayerDeathLog=1): hook on the death handler FUN_1403cd330(chr). It runs for enemies, so it only LOGS when the
// character is a player (same class as the local player, or a player-style handle). Questions it answers: does it fire for REMOTE
// players on each machine, at the DOWN or at the FINAL death, and what the state bytes look like. No behaviour change: the original
// is always called and its return value passed through (the real return type is unknown, so RAX is forwarded untouched).
typedef uintptr_t (__fastcall *DeathFn_t)(void* chr);
static DeathFn_t oDeath = nullptr;
static std::mutex g_deathMx;
static std::unordered_map<uint64_t, std::pair<ULONGLONG, uint32_t>> g_deathSeen;   // handle -> (tick, state signature)
static int g_deathLogs = 0;
static bool ReadHp(uintptr_t chr, int& hp) {
    uintptr_t holder = 0, hpm = 0;
    return chr && Rd(chr + kHpHolderOffset, holder) && holder && Rd(holder, hpm) && hpm && Rd(hpm + 0x140, hp);
}
// Live PvP drop: FUN_1405769d0(mgr, chr, lotId, p4=0, p5=1, p6=1, p7=0, &pos). p5/p6/p7 are UNVERIFIED guesses for a player chr
// (p6=1 skips the validity check, p7=0 = position from the chr, pos = a valid zero buffer). SEH-wrapped: -1 = exception.
typedef uint8_t (__fastcall *Spawner_t)(void* mgr, void* chr, int lotId, uint8_t p4, uint8_t p5, char p6, char p7, void* pos);
static int CallSpawner(void* mgr, void* chr, int lotId, uint8_t p5, char p6, char p7, void* pos) {
    __try { return (int)((Spawner_t)(g_base + rva::DpSpawner))(mgr, chr, lotId, 0, p5, p6, p7, pos); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return -1; }
}
static volatile ULONGLONG g_lastPlayerDeathTick = 0;   // last death-handler call for a player with hp <= 0 (for the arrival comparison)
static volatile ULONGLONG g_lastPlayerEntryTick = 0;   // last drop entry whose source is a player-style handle (set in AddMapItem)
static volatile ULONGLONG g_pvpTokenTick = 0;          // my participation token: time of the last player-victim death handler where I had hit him
static volatile uint64_t  g_pvpTokenVictim = 0;
static volatile ULONGLONG g_pvpTokenUsedTick = 0;      // time of the first entry a token kept (the 3 entries of one group come in the same ms); 0 = token unused
static volatile ULONGLONG g_pvpPendingKeptTick = 0;    // last time an entry was kept by the "pending hit" path (entry arrived before the death handler)
static volatile ULONGLONG g_selfDeathTick = 0;         // last time my own player's death handler ran with hp <= 0
static std::unordered_map<uint64_t, ULONGLONG> g_pvpSeen;   // victim handle -> tick of the last PVP-DROP line / handler call (10 s dedupe)
static const ULONGLONG kPvpDedupeMs = 10000ULL;
static void LogDeathHandler(uintptr_t chr) {
    uintptr_t local = LocalPlayer();
    uint64_t h = 0, vt = 0, lvt = 0;
    Rd(chr + 8, h); Rd(chr, vt);
    if (local) Rd(local, lvt);
    (void)vt; (void)lvt;
    if (!IsRealPlayerHandle(h)) {
        // Player-style handle of another class (e.g. 10E0xxxx = a player's transformed form): ignored, logged once per handle.
        if ((h >> 32) == 0xFFFFFFFFULL && g_cfg.pvpDropShadow) {
            static std::set<uint64_t> ignoredSeen;
            bool first;
            { std::lock_guard<std::mutex> lk(g_deathMx); first = ignoredSeen.size() < 64 && ignoredSeen.insert(h).second; }
            if (first) LogNow("PVP ignored non-player handle %016llX (not class 10C0xxxx; transformed form?) -- no PvP drop for it", (unsigned long long)h);
        }
        return;
    }
    uint32_t st = 0; uint8_t f499 = 0, f1f7 = 0, f1f9 = 0;
    Rd(chr + 0x70, st); Rd(chr + 499, f499); Rd(chr + 0x1F7, f1f7); Rd(chr + 0x1F9, f1f9);
    uint64_t k198 = 0, l1A0 = 0;                         // killing-blow / last-hit handles (l1A0 on a remote victim = my handle if I hit him)
    Rd(chr + 0x198, k198); Rd(chr + 0x1A0, l1A0);
    int hp = -1, maxHp = -1;
    bool hpOk = false;
    uintptr_t holder = 0, hpm = 0;
    if (Rd(chr + kHpHolderOffset, holder) && holder && Rd(holder, hpm) && hpm) { hpOk = Rd(hpm + 0x140, hp); Rd(hpm + kMaxHpOffset, maxHp); }
    const uint32_t sig = st ^ ((uint32_t)f499 << 16) ^ ((uint32_t)f1f7 << 8) ^ ((uint32_t)f1f9 << 24) ^ (hp <= 0 ? 0x80000000u : 0u);
    const ULONGLONG now = GetTickCount64();
    bool printLine = false, printPvp = false;
    ULONGLONG pvpSkippedAgo = ~0ULL;
    {
        std::lock_guard<std::mutex> lk(g_deathMx);
        if (g_cfg.playerDeathLog && g_deathLogs < 600) {
            auto it = g_deathSeen.find(h);
            if (it == g_deathSeen.end() || it->second.second != sig || now - it->second.first >= 3000) {   // same state within 3 s = skip
                g_deathSeen[h] = { now, sig };
                if (g_deathSeen.size() > 64) g_deathSeen.clear();
                ++g_deathLogs;
                printLine = true;
            }
        }
        if (g_cfg.pvpDropShadow && hpOk && hp <= 0) {           // hp > 0 calls are ignored; one PVP-DROP line per victim per 60 s
            auto it = g_pvpSeen.find(h);
            if (it == g_pvpSeen.end() || now - it->second >= kPvpDedupeMs) {
                g_pvpSeen[h] = now;
                if (g_pvpSeen.size() > 64) g_pvpSeen.clear();
                printPvp = true;
            } else {
                pvpSkippedAgo = now - it->second;
                it->second = now;   // a handler that keeps repeating (dead player, ~8 s) keeps being skipped instead of passing every second call
            }
        }
    }
    if (hpOk && hp <= 0) g_lastPlayerDeathTick = now;
    if (pvpSkippedAgo != ~0ULL) {
        char wcs[16]; WallClock(wcs, sizeof wcs);
        LogNow("PVP-DROP SKIPPED (dedupe, %llu ms since last) victim=%016llX%s wall=%s", (unsigned long long)pvpSkippedAgo, (unsigned long long)h, chr == local ? " (you)" : "", wcs);
    }
    if (!printLine && !printPvp) return;
    const int mv = MarkerValue();                            // marker of the LOCAL player
    if (printLine) {
        char wc[16]; WallClock(wc, sizeof wc);
        LogNow("DEATH-HANDLER chr=%p handle=%016llX%s state70=%u hp=%d/%d f499=%02X f1F7=%02X f1F9=%02X k198=%016llX l1A0=%016llX wall=%s%s",
               (void*)chr, (unsigned long long)h, chr == local ? " (you)" : "", (unsigned)st, hp, maxHp, (unsigned)f499, (unsigned)f1f7, (unsigned)f1f9,
               (unsigned long long)k198, (unsigned long long)l1A0, wc, MarkerSuffix(mv));
    }
    if (printPvp) {
        // SHADOW ONLY: nothing is spawned or gated. Participation = my last recorded hit on this victim (g_hit, keyed by this
        // machine's handle for him) within PvpWindowSeconds, or l1A0 == my handle.
        uint64_t myH = 0;
        if (local) Rd(local + 8, myH);
        ULONGLONG ago = ~0ULL;
        { std::lock_guard<std::mutex> lk(g_setMx); auto it = g_hit.find(h); if (it != g_hit.end()) ago = now - it->second; }
        const bool victimIsMe = (chr == local);
        const bool inWin = (ago != ~0ULL) && ago <= (ULONGLONG)g_cfg.pvpWindowSeconds * 1000ULL;
        const bool l1Me = !victimIsMe && myH && l1A0 == myH;   // log hint ONLY (l1A0 is stale: never reset between deaths)
        const bool part = !victimIsMe && inWin;                 // participation = a timestamped hit within PvpWindowSeconds, nothing else
        const char* reason = victimIsMe ? "victim is me" : !part ? "no hit by me" : mv == 1 ? "marker active"
                           : (mv == -2 ? "would keep/gate (participated; marker probe off)" : "would keep (participated, no marker)");
        char agoBuf[32]; if (ago == ~0ULL) snprintf(agoBuf, sizeof agoBuf, "never"); else snprintf(agoBuf, sizeof agoBuf, "%llu ms ago", (unsigned long long)ago);
        char entBuf[40]; const ULONGLONG te = g_lastPlayerEntryTick;
        if (te && now - te < 60000ULL) snprintf(entBuf, sizeof entBuf, "%llu ms ago", (unsigned long long)(now - te)); else snprintf(entBuf, sizeof entBuf, "none");
        char wc[16]; WallClock(wc, sizeof wc);
        LogNow("PVP-DROP WOULD SPAWN victim=%016llX%s participated=%s (my last hit: %s, l1A0==me (stale hint only): %s, window=%ds) marker=%s hostRole=%s lastPlayerEntry=%s wall=%s -> %s",
               (unsigned long long)h, victimIsMe ? " (you)" : "", part ? "yes" : "no", agoBuf, l1Me ? "yes" : "no", g_cfg.pvpWindowSeconds,
               mv == 1 ? "yes" : mv == 0 ? "no" : mv == -1 ? "err" : "off", RoleTag(), entBuf, wc, reason);
        // 0.7.1: consume this victim's hits (a reassigned handle must not inherit them) and store my participation token.
        if (!victimIsMe) { std::lock_guard<std::mutex> lk(g_setMx); g_hit.erase(h); g_dmg.erase(h); }
        if (part) {
            g_pvpTokenTick = now; g_pvpTokenVictim = h;
            // new token = unused, unless the entries of THIS death were already kept by the pending-hit path just before the handler
            const ULONGLONG pk = g_pvpPendingKeptTick;
            g_pvpTokenUsedTick = (pk && now - pk <= 5000ULL) ? pk : 0;
        }
        if (victimIsMe) g_selfDeathTick = now;
        if (g_cfg.pvpMode == 2) {
            // Live: only the host (Role=host in the ini, not auto) spawns, always (clients decide with their token), never with the marker active.
            const char* skip = EffectiveRole() != 0 ? "Role is not host" : (mv == 1 ? "marker active" : (mv != 0 ? "marker unknown (set FinalMarkerState)" : nullptr));
            if (skip) {
                LogNow("PVP-DROP NOT SPAWNED victim=%016llX (%s) wall=%s", (unsigned long long)h, skip, wc);
            } else {
                uintptr_t mgr = 0;
                alignas(16) static float zero16[4] = { 0.f, 0.f, 0.f, 0.f };
                int ret = Rd(g_base + rva::ItemMgrGlobal, mgr) && mgr ? CallSpawner((void*)mgr, (void*)chr, g_cfg.pvpDropLot, (uint8_t)g_cfg.pvpSpawnP5, (char)g_cfg.pvpSpawnP6, (char)g_cfg.pvpSpawnP7, zero16) : -2;
                LogNow("PVP-DROP SPAWNED ret=%d victim=%016llX lot=%d p4=0 p5=%d p6=%d p7=%d wall=%s%s", ret, (unsigned long long)h, g_cfg.pvpDropLot, g_cfg.pvpSpawnP5, g_cfg.pvpSpawnP6, g_cfg.pvpSpawnP7, wc, ret == -1 ? " (EXCEPTION in the spawner)" : (ret == -2 ? " (item manager not readable)" : ""));
            }
        }
    }
}
// LOG ONLY (PlayerDeathLog=1): hook on the enemy drop function FUN_1403df550 to learn the REAL arguments of a vanilla Dormant Power drop.
// Signature from the decompile: byte f(chr, p2, p3, lot, p5, p6, p7, p8, p9). The original is always called with the same arguments.
typedef uint8_t (__fastcall *EnemyDrop_t)(void* chr, uint32_t p2, uint8_t p3, uint32_t lot, uint8_t p5, uint64_t p6, uint32_t p7, char p8, uint32_t p9);
static EnemyDrop_t oEnemyDrop = nullptr;
static int g_enemyDropLogs = 0;
static uint8_t __fastcall HookEnemyDrop(void* chr, uint32_t p2, uint8_t p3, uint32_t lot, uint8_t p5, uint64_t p6, uint32_t p7, char p8, uint32_t p9) {
    const bool lg = g_cfg.playerDeathLog && g_enemyDropLogs < 400;
    uint64_t h = 0;
    if (lg) {
        ++g_enemyDropLogs;
        Rd((uintptr_t)chr + 8, h);
        char wc[16]; WallClock(wc, sizeof wc);
        LogDetail("ENEMYDROP-CALL chr=%p handle=%016llX p2=%u p3=%u lot=%u p5=%u p6=0x%llX p7=%u p8=%d p9=%u wall=%s", chr, (unsigned long long)h,
               (unsigned)p2, (unsigned)p3, (unsigned)lot, (unsigned)p5, (unsigned long long)p6, (unsigned)p7, (int)p8, (unsigned)p9, wc);
    }
    const uint8_t r = oEnemyDrop(chr, p2, p3, lot, p5, p6, p7, p8, p9);
    if (lg) LogDetail("ENEMYDROP-RET handle=%016llX ret=%u", (unsigned long long)h, (unsigned)r);
    return r;
}
static uintptr_t __fastcall HookDeath(void* chr) {
    if ((g_cfg.playerDeathLog || g_cfg.pvpDropShadow) && chr) LogDeathHandler((uintptr_t)chr);
    return oDeath(chr);
}

static void __fastcall HookApplyHit(void* target, void* attacker, void* hit, void* a4, char a5, char a6) {
    RecordHit(target, attacker, hit);
    oApplyHit(target, attacker, hit, a4, a5, a6);
    if (g_cfg.playerDeathLog) LogPlayerDown(target, attacker);
}

static int __fastcall HookGiveRunes(void* player, float amount, void* enemy, uint64_t p4) {
    uintptr_t ret = (uintptr_t)_ReturnAddress();
    // only the enemy-kill reward path: called from EnemyRuneReward with the enemy as third argument
    if (enemy && ret == g_base + rva::GiveRunesRet) {
        uint64_t handle = 0;
        bool known = Rd((uintptr_t)enemy + 8, handle);
        bool involved = false;
        bool shareTooLow = false;
        char shareText[80] = "";
        if (known && g_cfg.logLevel >= 3) DiagKill((uintptr_t)enemy, handle);
        if (known) {
            ULONGLONG now = GetTickCount64();
            std::lock_guard<std::mutex> lk(g_setMx);
            auto it = g_hit.find(handle);
            if (it != g_hit.end()) {
                involved = (now - it->second) <= (ULONGLONG)g_cfg.expireSeconds * 1000ULL;
                g_hit.erase(it);                     // enemy is dead; forget it
                if (involved) {
                    g_paid[handle] = now;            // (Dormant Power drops re-check their own damage share)
                    if (g_paid.size() > 256)
                        for (auto pt = g_paid.begin(); pt != g_paid.end();) { if (now - pt->second > kPaidKeepMs) pt = g_paid.erase(pt); else ++pt; }
                }
            }
            if (involved) {                          // optional minimum share of the enemy's max HP (fail open if unknown)
                auto di = g_dmg.find(handle);
                if (di != g_dmg.end() && di->second.maxHp > 0) {
                    const double share = 100.0 * (double)di->second.dmg / (double)di->second.maxHp;
                    snprintf(shareText, sizeof shareText, ", damage share %.1f%% of max HP %d", share, di->second.maxHp);
                    if (g_cfg.runeMinShare > 0 && share < (double)g_cfg.runeMinShare) shareTooLow = true;
                }
            }
        }
        if (!known) {
            LogKill("REWARD enemy unreadable -> pay (safe default) amount=%.1f", amount);
        } else if (involved && !shareTooLow) {
            LogKill("REWARD enemy=%016llX amount=%.1f -> PAY (you hit it%s)", (unsigned long long)handle, amount, shareText);
        } else if (shareTooLow) {
            if (g_cfg.block) {
                LogKill("REWARD enemy=%016llX amount=%.1f -> BLOCKED (you hit it but dealt less than %d%% of its max HP%s)", (unsigned long long)handle, amount, g_cfg.runeMinShare, shareText);
                amount = 0.0f;
            } else {
                LogKill("REWARD enemy=%016llX amount=%.1f -> WOULD BLOCK (damage share below %d%%%s) (shadow mode)", (unsigned long long)handle, amount, g_cfg.runeMinShare, shareText);
            }
        } else if (g_cfg.block) {
            LogKill("REWARD enemy=%016llX amount=%.1f -> BLOCKED (you never hit it)", (unsigned long long)handle, amount);
            amount = 0.0f;
        } else {
            LogKill("REWARD enemy=%016llX amount=%.1f -> WOULD BLOCK (shadow mode)", (unsigned long long)handle, amount);
        }
    }
    return oGiveRunes(player, amount, enemy, p4);
}


// Drops of killed enemies (Dormant Powers, special enemy loot) are created per machine, 1-6 s before the enemy's
// death handler runs. The entry's source is the killed enemy's handle, the same value the hit set is keyed by.
// Returning 0 is the path the game itself takes when it rejects a duplicate entry.
static std::mutex g_roleMx;
static ULONGLONG g_lastOwnTick = 0;      // last time a 0x5Axx group (the host's own) was created on this machine
static const char* RoleTag() {
    if (g_cfg.role == 0) return "host(ini)";
    if (g_cfg.role == 1) return "client(ini)";
    { const int sl = LocalSlot(); static thread_local char b[40];
      if (sl >= 1) { snprintf(b, sizeof b, "auto:slot%d=%s", sl, sl == 1 ? "host" : "client"); return b; } }
    ULONGLONG last;
    { std::lock_guard<std::mutex> lk(g_roleMx); last = g_lastOwnTick; }
    return (last && GetTickCount64() - last <= kHostMemoryMs) ? "auto:host-seen" : "auto:client-or-unknown";
}

// Gate for a player-death drop entry (source high dword FFFFFFFF). The host's numbering of the victim cannot be mapped on a client, so the
// decision uses time instead: KEEP only with a participation token from this machine's death handler (<= 20 s before the entry), or, when
// the handler has not run yet here, with an unconsumed recent hit on a player. The victim never keeps it (hp <= 0 or own death handler).
// KNOWN LIMIT: with two victims inside the window a participant of one can keep the entry of the other.
static volatile int g_slotOffsetM = 0;   // my drop slot offset m, learned from a KEPT enemy drop on a non-host machine (2 for both clients seen so far)
static bool WrQ(uintptr_t addr, uint64_t v) {
    __try { *(volatile uint64_t*)addr = v; return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static int SlotFromFlags(uint16_t f) {   // second nibble of the entry flags = receiving slot (A=1, D=2, F=3; 4+ unknown)
    switch ((f >> 8) & 0xF) { case 0xA: return 1; case 0xD: return 2; case 0xF: return 3; default: return 0; }
}
static bool PvpEntryGate(uint64_t src, uint32_t idLow, uint16_t flags, bool* keptOut, uint64_t* victimOut) {
    const ULONGLONG now = GetTickCount64(), kWin = 20000ULL;
    const int mv = MarkerValue();
    const ULONGLONG tTok = g_pvpTokenTick, tSelf = g_selfDeathTick, tDeath = g_lastPlayerDeathTick;
    int myHp = -1;
    const bool hpOk = ReadHp(LocalPlayer(), myHp);
    const bool tokenYes = tTok && (now - tTok) <= kWin;
    // Victim is me: with a player-handle source (the HOST's own group) the source is the victim's handle + 0x64 (m=1); with no source
    // (a client) only the heuristic is possible: my hp <= 0 or my own death handler just ran.
    const bool srcIsPlayer = IsRealPlayerHandle(src);
    uint64_t myHandle = 0;
    { uintptr_t lp = LocalPlayer(); if (lp) Rd(lp + 8, myHandle); }
    const bool victimMe = srcIsPlayer ? (myHandle && (src - 0x64ULL) == myHandle)
                                      : ((hpOk && myHp <= 0) || (tSelf && (now - tSelf) <= kWin));
    bool keep = false;
    uint64_t vict = 0;     // the victim's LOCAL handle on this machine, when known (for PvpClientSourceFix)
    const char* why = "no token";
    if (g_cfg.pvpDropForceKeep) { keep = true; why = "PvpDropForceKeep (test)"; }
    else if (mv == 1) { why = "marker active (boss fight)"; }
    else if (victimMe) { why = srcIsPlayer ? "victim is me (source handle - 0x64 = my player)" : "victim is me (no source: my hp <= 0 or my own death handler)"; }
    else if (tokenYes) {
        // The token keeps ONE group: the first entry marks it used, the other entries of that group (same ms) are kept for 2 s, later ones are gated.
        const ULONGLONG tUsed = g_pvpTokenUsedTick;
        if (!tUsed) { g_pvpTokenUsedTick = now; keep = true; vict = g_pvpTokenVictim; why = "token from the death handler (first entry)"; }
        else if (now - tUsed <= 2000ULL) { keep = true; vict = g_pvpTokenVictim; why = "token from the death handler (same group)"; }
        else { why = "token already used (an earlier entry kept it)"; }
    }
    else if (!(tDeath && (now - tDeath) <= kWin)) {
        bool pending = false;
        {
            std::lock_guard<std::mutex> lk(g_setMx);
            ULONGLONG bestTick = 0;
            for (auto& kv : g_hit)
                if (IsRealPlayerHandle(kv.first) && (now - kv.second) <= (ULONGLONG)g_cfg.pvpWindowSeconds * 1000ULL) { pending = true; if (kv.second >= bestTick) { bestTick = kv.second; vict = kv.first; } }
        }
        if (pending) { keep = true; g_pvpPendingKeptTick = now; why = "pending hit on a player (death handler has not run here yet)"; }
    }
    char dt[32] = "-"; if (tTok) snprintf(dt, sizeof dt, "%llu ms", (unsigned long long)(now - tTok));
    char wc[16]; WallClock(wc, sizeof wc);
    const bool live = (g_cfg.pvpMode == 2);
    LogNow("PVP-ENTRY %s source=%016llX id=%08X flags=0x%04X token=%s dt=%s hp=%d wall=%s (%s)", keep ? "KEEP" : (live ? "GATE" : "WOULD GATE"), (unsigned long long)src, idLow, (unsigned)flags, tokenYes ? "yes" : "no", dt, myHp, wc, why);
    if (keptOut) *keptOut = keep;
    if (victimOut) *victimOut = vict;
    return (!keep && live);
}

static bool ShouldSkipKillDrop(uintptr_t entry) {
    uint32_t idLow = 0; uint64_t src = 0; uint16_t flags = 0;
    if (!Rd(entry + kEntryIdOffset, idLow) || !Rd(entry + kEntrySourceOffset, src)) return false;
    Rd(entry + kEntryFlagsOffset, flags);
    // Who is the entry for? entry+0x68 was FFFFFFFFFFFFFFFF for kill drops and the player's handle for chests and floor loot in
    // the solo logs. In a session with several players this shows whose entry each machine creates (UNVERIFIED meaning).
    uint64_t owner = 0;
    Rd(entry + 0x68, owner);
    uint64_t localHandle = 0;
    { uintptr_t lp = LocalPlayer(); if (lp) Rd(lp + 8, localHandle); }
    const char* ownerTag = owner == ~0ULL ? "none" : (localHandle && owner == localHandle) ? "you" : "other";
    // Player-death drop: on the host the source is the victim's handle (+0x64*m); on a CLIENT the entry arrives with NO source (all F), category
    // 2 and choice flags (Test C). Enemy kill drops had a source in every log, so a source-less choice drop is taken as a player death when PvP is on.
    const bool noSrcKill = (src == ~0ULL) && ((idLow & 0xF) == kKillDropCategoryNibble) && ((flags & kChoiceFlagMask) != 0);
    const bool playerSrc = (IsRealPlayerHandle(src)   // source = a real player handle (class 10C0xxxx)
                           || (noSrcKill && g_cfg.pvpMode != 0));
    if (g_cfg.dropMode == 0 && !playerSrc) return false;   // only the PvP drop is active: enemy drops stay untouched
    if (playerSrc && g_cfg.pvpMode == 0) return false;     // PvP drop off: untouched
    if ((idLow & 0xF) != kKillDropCategoryNibble) {
        if (g_cfg.logLevel >= 2) LogHit("DROP other entry category=0x%02X source=%016llX flags=0x%04X owner=%016llX(%s) -> untouched", idLow & 0xFF, (unsigned long long)src, (unsigned)flags, (unsigned long long)owner, ownerTag);
        return false;
    }
    if (!playerSrc && (src & 0xFFFFFFFFULL) == 0xFFFFFFFFULL) {
        LogKill("DROP kill-drop entry without source (id=%08X) -> untouched", idLow);
        return false;
    }
    if (g_cfg.dropFilter == 1 && !g_cfg.dropTestBlockAll && (flags & kChoiceFlagMask) == 0) {
        LogDetail("DROP kill-drop source=%016llX id=%08X flags=0x%04X owner=%016llX(%s) -> untouched (not a choice drop, so not a Dormant Power)", (unsigned long long)src, idLow, (unsigned)flags, (unsigned long long)owner, ownerTag);
        return false;
    }
    // Is this group for THIS machine's player? The host's own group has flags 0x5Axx. Role=host: only that one. Role=client: every
    // group created here. Role=auto: decided from the pattern described at kBurstMs.
    // 3-player logs: the host makes a SECOND burst per kill (flags 0x6Axx/6Dxx/6Fxx, or only that burst). The host's own slot-1
    // group always has 0xA in the low nibble of the high byte (0x5A.. or 0x6A..). A machine that has seen a 0x5Axx group (or
    // Role=host) is the host, so its slot-1 group of ANY burst is its own. A client never has host memory and is unaffected.
    const int role = EffectiveRole();
    const unsigned hi = (flags >> 8) & 0xFF;
    const bool own5A = (hi == kHostOwnFlagsHigh);
    const bool slot1 = ((hi & 0x0F) == 0x0A);
    const ULONGLONG nowT = GetTickCount64();
    bool hostOwn = own5A;
    if (!own5A && slot1 && role != 1) {
        ULONGLONG last0;
        { std::lock_guard<std::mutex> lk(g_roleMx); last0 = g_lastOwnTick; }
        if (role == 0 || (last0 && (nowT - last0) <= kHostMemoryMs)) hostOwn = true;
    }
    bool mine;
    const char* verdict;
    if (hostOwn) {
        { std::lock_guard<std::mutex> lk(g_roleMx); g_lastOwnTick = nowT; }
        mine = true; verdict = own5A ? "own group (flags 0x5Axx)" : "own group (host slot 1, later burst)";
    } else if (role == 1) {
        mine = true; verdict = (g_cfg.role == 1) ? "Role=client" : "auto: client (local slot)";
    } else if (role == 0) {
        mine = false; verdict = "Role=host";
    } else {
        ULONGLONG last;
        { std::lock_guard<std::mutex> lk(g_roleMx); last = g_lastOwnTick; }
        const ULONGLONG age = last ? (nowT - last) : ~0ULL;
        if (last && age <= kBurstMs) { mine = false; verdict = "auto: host burst, group of another slot"; }
        else if (!last || age > kHostMemoryMs) { mine = true; verdict = "auto: no 0x5Axx group here, so this is a client's own group"; }
        else { mine = false; verdict = "auto: ambiguous, passing"; }
    }
    if (!mine) {
        LogDetail("DROP kill-drop source=%016llX id=%08X flags=0x%04X owner=%016llX(%s) -> PASS (group for another player; %s)", (unsigned long long)src, idLow, (unsigned)flags, (unsigned long long)owner, ownerTag, verdict);
        return false;
    }
    if (playerSrc) {   // player-death drop: token gate instead of the enemy hit-set gate
        bool kept = false; uint64_t victimH = 0;
        const bool skip = PvpEntryGate(src, idLow, flags, &kept, &victimH);
        if (kept && g_cfg.pvpClientSourceFix && src == ~0ULL && !hostOwn && role != 0) {
            // Client only: the vanilla client entries carry source = dead chr handle + 0x64*m and show 3 choices; PvP entries arrive without a source.
            // m = my slot. Order: ini override > the game's own local slot (equal to m in every log so far, slots 1..5) > learned from a kept enemy drop > flags.
            // The learned value alone was wrong in a 6-player lobby (a drop that delivered the groups of ALL slots overwrote it with 6 on the slot-5 client).
            int m = g_cfg.pvpClientSlotOffset; const char* mSrc = "ini";
            if (m < 1 || m > 6) { m = LocalSlot(); mSrc = "local slot"; }
            if (m < 1 || m > 6) { m = g_slotOffsetM; mSrc = "learned"; }
            if (m < 1 || m > 6) { m = SlotFromFlags(flags); mSrc = "flags"; }
            if (victimH && m >= 1 && m <= 6) {
                const uint64_t nsrc = victimH + 0x64ULL * (uint64_t)m;
                if (WrQ(entry + kEntrySourceOffset, nsrc))
                    LogNow("PVP-ENTRY SOURCE FIXED old=%016llX new=%016llX (m=%d from %s, victim local handle %016llX)", (unsigned long long)src, (unsigned long long)nsrc, m, mSrc, (unsigned long long)victimH);
                else LogNow("PVP-ENTRY SOURCE FIX FAILED (entry not writable)");
            } else {
                LogNow("PVP-ENTRY SOURCE NOT FIXED (%s)", !victimH ? "victim unknown on this machine" : "slot offset unknown (flags nibble not A/D/F and no ini value)");
            }
        }
        return skip;
    }
    // TEST (ClientSkipHostSlot=1): on a client the host's slot-1 group is not its own; skip it.
    if (!hostOwn && slot1 && g_cfg.clientSkipHostSlot) {
        if (g_cfg.dropMode == 2) {
            LogKill("DROP kill-drop source=%016llX id=%08X flags=0x%04X -> SKIPPED (host's slot-1 group on a client)", (unsigned long long)src, idLow, (unsigned)flags);
            return true;
        }
        LogKill("DROP kill-drop source=%016llX id=%08X flags=0x%04X -> WOULD SKIP (host's slot-1 group on a client) (shadow mode)", (unsigned long long)src, idLow, (unsigned)flags);
        return false;
    }
    // The real enemy handle is source - 0x64*m: m = 0 or 1 for the host's own group, 1..6 for a client's group.
    const int kLo = hostOwn ? 0 : 1, kHi = hostOwn ? 1 : kSlotMax;
    bool involved = false;
    int matchedK = -1;
    uint64_t matchedBase = 0;
    if (!g_cfg.dropTestBlockAll) {
        ULONGLONG now = GetTickCount64();
        std::lock_guard<std::mutex> lk(g_setMx);
        for (int k = kLo; k <= kHi && !involved; ++k) {
            const uint64_t delta = (uint64_t)k * kSlotStep;
            if ((src & 0xFFFFFFFFULL) < delta) continue;
            const uint64_t base = src - delta;
            auto it = g_hit.find(base);
            if (it != g_hit.end() && (now - it->second) <= (ULONGLONG)g_cfg.expireSeconds * 1000ULL) involved = true;
            else {
                auto pt = g_paid.find(base);
                if (pt != g_paid.end() && (now - pt->second) <= kPaidKeepMs) involved = true;
            }
            if (involved) { matchedK = k; matchedBase = base; }
        }
    }
    // minimum share of the enemy's max HP (fail open when the HP or the damage is unknown)
    char shareText[96] = "";
    bool shareTooLow = false;
    if (involved) {
        std::lock_guard<std::mutex> lk(g_setMx);
        auto di = g_dmg.find(matchedBase);
        if (di != g_dmg.end() && di->second.maxHp > 0) {
            const double share = 100.0 * (double)di->second.dmg / (double)di->second.maxHp;
            snprintf(shareText, sizeof shareText, ", damage share %.1f%% of max HP %d", share, di->second.maxHp);
            if (g_cfg.dropMinShare > 0 && share < (double)g_cfg.dropMinShare) shareTooLow = true;
        } else {
            snprintf(shareText, sizeof shareText, ", damage share unknown");
        }
    }
    if (involved && !shareTooLow) {
        if (!hostOwn && matchedK >= 1) {   // learn my slot offset m (fallback for PvpClientSourceFix); ignore other slots' groups when the local slot is known
            const int ls = LocalSlot();
            if (ls < 1 || ls == matchedK) g_slotOffsetM = matchedK;
            // Verification of the rule "m == local slot" from the logs: own-group entries (flags 0x5xxx) should always match; log each distinct result once.
            if (ls >= 1 && (flags >> 12) == 5) {
                static volatile LONG s_seen = 0;   // bit mask of results already logged: bit (matchedK) = OK, bit (8+matchedK) = mismatch
                const LONG bit = (ls == matchedK) ? (1L << (matchedK & 7)) : (1L << (8 + (matchedK & 7)));
                if (!(s_seen & bit)) {
                    s_seen |= bit;
                    LogNow("SLOT CHECK %s: kept own-group enemy drop has slot offset %d, local slot is %d", ls == matchedK ? "OK" : "MISMATCH (rule m == local slot is wrong here, send this log)", matchedK, ls);
                }
            }
        }
        LogKill("DROP kill-drop source=%016llX id=%08X flags=0x%04X owner=%016llX(%s) -> KEEP (you took part: enemy %016llX, slot offset %d%s)", (unsigned long long)src, idLow, (unsigned)flags, (unsigned long long)owner, ownerTag, (unsigned long long)matchedBase, matchedK, shareText);
        return false;
    }
    if (shareTooLow) {
        if (g_cfg.dropMode == 2) {
            LogKill("DROP kill-drop source=%016llX id=%08X flags=0x%04X -> SKIPPED (you hit it but dealt less than %d%% of its max HP%s)", (unsigned long long)src, idLow, (unsigned)flags, g_cfg.dropMinShare, shareText);
            return true;
        }
        LogKill("DROP kill-drop source=%016llX id=%08X flags=0x%04X -> WOULD SKIP (damage share below %d%%%s) (shadow mode)", (unsigned long long)src, idLow, (unsigned)flags, g_cfg.dropMinShare, shareText);
        return false;
    }
    if (g_cfg.dropMode == 2) {
        LogKill("DROP kill-drop source=%016llX id=%08X flags=0x%04X owner=%016llX(%s) -> SKIPPED (you never hit it)%s", (unsigned long long)src, idLow, (unsigned)flags, (unsigned long long)owner, ownerTag, g_cfg.dropTestBlockAll ? " [test: block all]" : "");
        return true;
    }
    LogKill("DROP kill-drop source=%016llX id=%08X flags=0x%04X owner=%016llX(%s) -> WOULD SKIP (shadow mode)", (unsigned long long)src, idLow, (unsigned)flags, (unsigned long long)owner, ownerTag);
    return false;
}

// Diagnostic (DropStackTrace=1): for kill drop entries, the image-range values on the stack above the hook = the call chain
// that created the drop (return addresses mixed with some stale values). Limited to 40 lines per session.
static int g_stackLogs = 0;
static void LogDropStack(uintptr_t entry, uintptr_t* sp) {
    uint32_t idLow = 0; uint64_t src = 0; uint16_t flags = 0;
    if (!Rd(entry + kEntryIdOffset, idLow) || (idLow & 0xF) != kKillDropCategoryNibble) return;
    Rd(entry + kEntrySourceOffset, src);
    Rd(entry + kEntryFlagsOffset, flags);
    if (g_stackLogs >= 40) return;
    ++g_stackLogs;
    std::string frames;
    char t[32];
    int n = 0;
    for (int i = 0; i < 96 && n < 16; ++i) {
        uint64_t v = 0;
        if (!Rd((uintptr_t)(sp + i), v)) break;
        if (v >= g_base && v < g_base + g_imageSize) { snprintf(t, sizeof t, " %llX", (unsigned long long)(v - g_base)); frames += t; ++n; }
    }
    LogKill("DROP-STACK source=%016llX flags=0x%04X return RVAs:%s", (unsigned long long)src, (unsigned)flags, frames.c_str());
}

// SHADOW (PvpDropShadow=1): log every map item entry whose source high dword is FFFFFFFF (a player-style handle, or all-F = none), with
// flags, owner and the time since the last player death handler on this machine. Vanilla is expected to make none for player deaths.
static int g_pvpEntryLogs = 0;
static void LogPlayerSourceEntry(uintptr_t entry) {
    uint32_t idLow = 0; uint64_t src = 0, owner = 0; uint16_t flags = 0;
    if (!Rd(entry + kEntryIdOffset, idLow) || !Rd(entry + kEntrySourceOffset, src)) return;
    if ((src >> 32) != 0xFFFFFFFFULL) return;
    if (g_pvpEntryLogs >= 200) return;
    ++g_pvpEntryLogs;
    Rd(entry + kEntryFlagsOffset, flags); Rd(entry + 0x68, owner);
    const ULONGLONG now = GetTickCount64(), td = g_lastPlayerDeathTick;
    if ((src & 0xFFFFFFFFULL) != 0xFFFFFFFFULL) g_lastPlayerEntryTick = now;   // a real player-style handle, not "none"
    char rel[64];
    if (td) snprintf(rel, sizeof rel, "%llu ms after the last player death handler here", (unsigned long long)(now - td)); else snprintf(rel, sizeof rel, "no player death handler seen yet");
    char wc[16]; WallClock(wc, sizeof wc);
    LogDetail("PVP-DROP ENTRY category=0x%X id=%08X source=%016llX flags=0x%04X owner=%016llX wall=%s (%s)", idLow & 0xF, idLow, (unsigned long long)src, (unsigned)flags, (unsigned long long)owner, wc, rel);
}

static uintptr_t __fastcall HookAddMapItem(void* mgr, void* entry) {
    if (entry && g_cfg.pvpDropShadow) LogPlayerSourceEntry((uintptr_t)entry);
    if (entry && g_cfg.dropStackTrace) LogDropStack((uintptr_t)entry, (uintptr_t*)_AddressOfReturnAddress());
    if (entry && (g_cfg.dropMode != 0 || g_cfg.pvpMode != 0) && ShouldSkipKillDrop((uintptr_t)entry)) return 0;
    return oAddMapItem(mgr, entry);
}

// ---------------------------------------------------------------- startup
static void LoadConfig() {
    char path[MAX_PATH] = {};
    GetModuleFileNameA(g_self, path, MAX_PATH);
    g_dir = path;
    size_t slash = g_dir.find_last_of("\\/");
    g_dir = (slash == std::string::npos) ? std::string() : g_dir.substr(0, slash + 1);
    std::string ini = g_dir + "RewardManager.ini";

    g_cfg.iniPath = ini;
    g_cfg.iniFound = (GetFileAttributesA(ini.c_str()) != INVALID_FILE_ATTRIBUTES);
    const int ehRaw = (int)GetPrivateProfileIntA("Settings", "EnableHooks", -1, ini.c_str());
    g_cfg.iniHasEnableHooks = (ehRaw != -1);
    g_cfg.enableHooks   = (ehRaw != -1) && (ehRaw != 0);
    g_cfg.logLevel      = GetPrivateProfileIntA("Settings", "LogLevel", 1, ini.c_str());
    g_cfg.minDamage     = GetPrivateProfileIntA("Settings", "MinDamage", 0, ini.c_str());
    g_cfg.expireSeconds = GetPrivateProfileIntA("Settings", "ExpireSeconds", 900, ini.c_str());
    if (g_cfg.expireSeconds < 10) g_cfg.expireSeconds = 10;
    char buf[512] = {};
    GetPrivateProfileStringA("Settings", "Mode", "shadow", buf, sizeof buf, ini.c_str());
    g_cfg.block = (_stricmp(buf, "block") == 0);
    GetPrivateProfileStringA("Settings", "ApplyHitBytes", "", buf, sizeof buf, ini.c_str());
    g_cfg.applyHitBytes = buf;
    g_cfg.countAllies = GetPrivateProfileIntA("Settings", "CountAllies", 0, ini.c_str()) != 0;
    GetPrivateProfileStringA("Settings", "TeamOffset", "0x1D8", buf, sizeof buf, ini.c_str());
    g_cfg.teamOffset = (int)strtoul(buf, nullptr, 0);
    if (g_cfg.teamOffset <= 0 || g_cfg.teamOffset > 0x1000) g_cfg.teamOffset = 0x1D8;
    GetPrivateProfileStringA("Settings", "OwnerOffset", "0xB8", buf, sizeof buf, ini.c_str());
    g_cfg.ownerOffset = (int)strtoul(buf, nullptr, 0);
    if (g_cfg.ownerOffset <= 0 || g_cfg.ownerOffset > 0x1000) g_cfg.ownerOffset = 0xB8;
    g_cfg.ownerValue = (int)GetPrivateProfileIntA("Settings", "OwnerValue", 5, ini.c_str());
    g_cfg.diagDeep = GetPrivateProfileIntA("Settings", "DiagDeep", 0, ini.c_str()) != 0;
    GetPrivateProfileStringA("Settings", "DropMode", "off", buf, sizeof buf, ini.c_str());
    g_cfg.dropMode = _stricmp(buf, "block") == 0 ? 2 : (_stricmp(buf, "shadow") == 0 ? 1 : 0);
    g_cfg.dropTestBlockAll = GetPrivateProfileIntA("Settings", "DropTestBlockAll", 0, ini.c_str()) != 0;
    GetPrivateProfileStringA("Settings", "Role", "auto", buf, sizeof buf, ini.c_str());
    g_cfg.role = _stricmp(buf, "client") == 0 ? 1 : (_stricmp(buf, "host") == 0 ? 0 : 2);
    g_cfg.dropMinShare = (int)GetPrivateProfileIntA("Settings", "DropMinSharePercent", 0, ini.c_str());
    g_cfg.clientSkipHostSlot = GetPrivateProfileIntA("Settings", "ClientSkipHostSlot", 0, ini.c_str()) != 0;
    g_cfg.finalMarkerState = (int)GetPrivateProfileIntA("Settings", "FinalMarkerState", 0, ini.c_str());
    if (g_cfg.finalMarkerState < 0 || g_cfg.finalMarkerState > 0xFFFF) g_cfg.finalMarkerState = 0;
    g_cfg.pvpWindowSeconds = (int)GetPrivateProfileIntA("Settings", "PvpWindowSeconds", 60, ini.c_str());
    if (g_cfg.pvpWindowSeconds < 5) g_cfg.pvpWindowSeconds = 5;
    if (g_cfg.pvpWindowSeconds > 900) g_cfg.pvpWindowSeconds = 900;
    g_cfg.pvpDropShadow = GetPrivateProfileIntA("Settings", "PvpDropShadow", 0, ini.c_str()) != 0;   // 0.7.0 key, still honoured
    {
        char pm[64] = {};
        GetPrivateProfileStringA("Settings", "PvpDropMode", "", pm, sizeof pm, ini.c_str());
        g_cfg.pvpMode = _stricmp(pm, "live") == 0 ? 2 : (_stricmp(pm, "shadow") == 0 ? 1 : 0);
        if (g_cfg.pvpMode == 0 && g_cfg.pvpDropShadow && _stricmp(pm, "off") != 0) g_cfg.pvpMode = 1;
        g_cfg.pvpDropShadow = (g_cfg.pvpMode >= 1);   // the shadow logging and both hooks follow the mode
    }
    g_cfg.pvpMinDamage = (int)GetPrivateProfileIntA("Settings", "PvpMinDamage", 1, ini.c_str());
    if (g_cfg.pvpMinDamage < 0) g_cfg.pvpMinDamage = 0;
    g_cfg.pvpDropForceKeep = GetPrivateProfileIntA("Settings", "PvpDropForceKeep", 0, ini.c_str()) != 0;
    g_cfg.pvpDropLot = (int)GetPrivateProfileIntA("Settings", "PvpDropLot", 6120220, ini.c_str());
    g_cfg.pvpClientSourceFix = GetPrivateProfileIntA("Settings", "PvpClientSourceFix", 1, ini.c_str()) != 0;
    g_cfg.pvpClientSlotOffset = (int)GetPrivateProfileIntA("Settings", "PvpClientSlotOffset", 0, ini.c_str());
    g_cfg.hideRemoteMapMarkers = GetPrivateProfileIntA("Settings", "HideRemoteMapMarkers", 1, ini.c_str()) != 0;
    g_cfg.mapSkipMarkerUpdate = GetPrivateProfileIntA("Settings", "MapSkipMarkerUpdate", 1, ini.c_str()) != 0;
    g_cfg.pvpSpawnP5 = (int)GetPrivateProfileIntA("Settings", "PvpSpawnP5", 0, ini.c_str()) != 0 ? 1 : 0;
    g_cfg.pvpSpawnP6 = (int)GetPrivateProfileIntA("Settings", "PvpSpawnP6", 0, ini.c_str()) != 0 ? 1 : 0;
    g_cfg.pvpSpawnP7 = (int)GetPrivateProfileIntA("Settings", "PvpSpawnP7", 0, ini.c_str()) != 0 ? 1 : 0;
    g_cfg.dropStackTrace = GetPrivateProfileIntA("Settings", "DropStackTrace", 0, ini.c_str()) != 0;
    g_cfg.playerDeathLog = GetPrivateProfileIntA("Settings", "PlayerDeathLog", 0, ini.c_str()) != 0;
    g_cfg.runeMinShare = (int)GetPrivateProfileIntA("Settings", "RuneMinSharePercent", 10, ini.c_str());
    if (g_cfg.runeMinShare < 0) g_cfg.runeMinShare = 0;
    if (g_cfg.runeMinShare > 100) g_cfg.runeMinShare = 100;
    if (g_cfg.dropMinShare < 0) g_cfg.dropMinShare = 0;
    if (g_cfg.dropMinShare > 100) g_cfg.dropMinShare = 100;
    GetPrivateProfileStringA("Settings", "DropFilter", "choice", buf, sizeof buf, ini.c_str());
    g_cfg.dropFilter = _stricmp(buf, "all") == 0 ? 0 : 1;

    if (g_cfg.logLevel > 0) {
        std::string logPath = g_dir + "RewardManager.log";
        g_log = fopen(logPath.c_str(), "a");
    }
}

static std::string g_iniWarnText;
// ---------------------------------------------------------------- hide other players' markers on the minimap
// Port of SelfOnlyMap (selfonlymap.cpp, tested in game by the user in the full mod stack: other players' icons gone, pins and own marker kept).
// The game asks FUN_1401FE4C0 "how many remote players?". Two call sites drive the markers; each is a 5-byte `call rel32` that we overwrite with
// `mov eax,0` (B8 00 00 00 00), so the game believes there are no remote players to draw:
//   MarkerUpdateLoop  RVA C3BFF4 (clean build). If the bytes differ (another mod redirected the call) the site is found by code shape
//                     4C 8B F8 | E8 ?? ?? ?? ?? | 44 8B F0 33 FF 85 C0 7E ??  (exactly 1 match), else by "helper call next to a call to 90EE00".
//   UiMarkerListCopy  RVA AC9DF3, fixed address only.
//   SkipMarkerUpdate  (MapSkipMarkerUpdate=1, default; needed in the verified stack) the ONLY call to FUN_14090EE00 (RVA 90EE00, per-marker
//                     update) -> 31 C0 90 90 90 (xor eax,eax; nop x3). Applied after the two sites above are done.
// Byte-exact: if the bytes are not what we expect we refuse to write and log it. NOT ported on purpose: the optional data-vector sites
// (RVA 90E065, 90E0FD, "zeroDataCreation"): with them the user saw duplicate/leaked Dormant Power drops (cause unproven).
namespace maphide {
constexpr uint32_t  kBuildSizeOfImage   = 0x7C5D600;
constexpr uint32_t  kBuildTimeDateStamp = 0x69E0DC2A;
constexpr uintptr_t kHelperRva          = 0x1FE4C0;   // FUN_1401fe4c0 "remote player count"
constexpr uintptr_t kMarkerUpdateFnRva  = 0x90EE00;   // FUN_14090ee00 writes one remote marker
constexpr uint8_t   kMovEaxZero[5]      = { 0xB8, 0x00, 0x00, 0x00, 0x00 };
constexpr uint8_t   kXorEaxNops[5]      = { 0x31, 0xC0, 0x90, 0x90, 0x90 };
constexpr int       kMaxAttempts        = 240;        // x 500 ms = 2 minutes of waiting
constexpr DWORD     kRetryDelayMs       = 500;
constexpr int       kConfirmMismatches  = 3;          // consecutive mismatches before we trust them

struct Site {
    const char* name; uintptr_t rva; uint8_t expected[5];
    bool can_scan;          // may be located by scanning if the fixed rva does not match
    bool use_loop_pattern;  // scan may also use the loop code pattern
    bool done; int mismatches;
    bool applied_by_us; uintptr_t patched_rva; uint8_t original[5];   // filled in when we patch
};
static Site g_sites[] = {
    { "MarkerUpdateLoop", 0xC3BFF4, { 0xE8, 0xC7, 0x24, 0x5C, 0xFF }, true,  true,  false, 0, false, 0, {} },
    { "UiMarkerListCopy", 0xAC9DF3, { 0xE8, 0xC8, 0x46, 0x73, 0xFF }, false, false, false, 0, false, 0, {} },
};
static bool g_skip_update = true;
static uintptr_t g_skip_rva = 0;
static uint8_t g_skip_orig[5] = {};
static std::mutex g_mx;                      // one writer: worker thread vs RestoreAll
static std::atomic<bool> g_stop(false);

static void Log(const char* fmt, ...) {
    char b[900]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    LogNow("MAPHIDE %s", b);
}
static bool ReadBytes(const void* src, uint8_t* out, size_t n) { return SafeRead(src, out, n); }
static bool WriteBytes(void* dst, const uint8_t* bytes, size_t n) {
    DWORD old_protect = 0;
    if (!VirtualProtect(dst, n, PAGE_EXECUTE_READWRITE, &old_protect)) { Log("  VirtualProtect failed, error=%lu", GetLastError()); return false; }
    bool ok = true;
    __try { memcpy(dst, bytes, n); } __except (EXCEPTION_EXECUTE_HANDLER) { ok = false; }
    FlushInstructionCache(GetCurrentProcess(), dst, n);
    DWORD ignored = 0; VirtualProtect(dst, n, old_protect, &ignored);
    return ok;
}
static void Hex(const uint8_t* b, size_t n, char* out, size_t cap) {
    size_t used = 0; out[0] = '\0';
    for (size_t i = 0; i < n && used + 4 < cap; ++i) used += (size_t)snprintf(out + used, cap - used, i ? " %02x" : "%02x", b[i]);
}

enum class R { Patched, Retry, Mismatch, Failed };

// Try to patch the 5 bytes at `rva`, which must be a `call` we expect.
static R PatchAt(Site& s, uintptr_t rva, const uint8_t* expected) {
    uint8_t* target = (uint8_t*)(g_base + rva);
    uint8_t cur[5] = {};
    if (!ReadBytes(target, cur, sizeof(cur))) return R::Retry;
    char cur_txt[32]; Hex(cur, 5, cur_txt, sizeof(cur_txt));
    if (memcmp(cur, kMovEaxZero, 5) == 0) { Log("%s: already patched (%s) at rva %llx", s.name, cur_txt, (unsigned long long)rva); return R::Patched; }
    if (memcmp(cur, expected, 5) != 0) return R::Mismatch;
    if (!WriteBytes(target, kMovEaxZero, 5)) { Log("%s: FAILED, write error", s.name); return R::Failed; }
    s.applied_by_us = true; s.patched_rva = rva; memcpy(s.original, cur, 5);
    Log("%s: OK  rva=%llx  [%s] -> [b8 00 00 00 00]", s.name, (unsigned long long)rva, cur_txt);
    return R::Patched;
}

struct Range { uintptr_t rva; size_t size; };
static std::vector<Range> ExecutableSections() {
    std::vector<Range> out;
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)g_base;
    const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)(g_base + dos->e_lfanew);
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) out.push_back({ sec[i].VirtualAddress, sec[i].Misc.VirtualSize });
    return out;
}
static bool InExecutable(const std::vector<Range>& secs, uintptr_t rva) {
    for (const Range& r : secs) if (rva >= r.rva && rva < r.rva + r.size) return true;
    return false;
}

// Every `E8 rel32` in executable sections whose destination is `target_rva`.
static std::vector<uintptr_t> FindCallersOf(const std::vector<Range>& secs, uintptr_t target_rva) {
    constexpr size_t kChunk = 0x100000;
    std::vector<uintptr_t> found; std::vector<uint8_t> buf(kChunk + 8);
    for (const Range& sec : secs) {
        for (size_t off = 0; off < sec.size; off += kChunk) {
            const size_t n = (sec.size - off < kChunk + 4) ? (sec.size - off) : (kChunk + 4);
            if (n < 5 || !ReadBytes((void*)(g_base + sec.rva + off), buf.data(), n)) continue;
            for (size_t i = 0; i < kChunk && i + 5 <= n; ++i) {
                if (buf[i] != 0xE8) continue;
                int32_t rel = 0; memcpy(&rel, &buf[i + 1], 4);
                const int64_t dest = (int64_t)(sec.rva + off + i + 5) + rel;
                if (dest == (int64_t)target_rva) found.push_back(sec.rva + off + i);
            }
        }
    }
    return found;
}

// `E8` call destinations (rva) inside [site-back, site+fwd).
static std::vector<uintptr_t> CallTargetsNear(const std::vector<Range>& secs, uintptr_t site, size_t back, size_t fwd) {
    std::vector<uintptr_t> out;
    if (site < back) return out;
    std::vector<uint8_t> buf(back + fwd + 8);
    if (!ReadBytes((void*)(g_base + site - back), buf.data(), back + fwd)) return out;
    for (size_t i = 0; i + 5 <= back + fwd; ++i) {
        if (buf[i] != 0xE8) continue;
        int32_t rel = 0; memcpy(&rel, &buf[i + 1], 4);
        const int64_t dest = (int64_t)(site - back + i + 5) + rel;
        if (dest > 0 && InExecutable(secs, (uintptr_t)dest)) out.push_back((uintptr_t)dest);
    }
    return out;
}

static void LogDiagnostics(const std::vector<Range>& secs, const std::vector<uintptr_t>& helper_callers) {
    Log("--- diagnostics (send this log back if the map icons did not disappear) ---");
    Log("calls to helper rva %llx: %zu", (unsigned long long)kHelperRva, helper_callers.size());
    size_t shown = 0;
    for (uintptr_t c : helper_callers) {
        if (shown++ >= 80) break;
        std::vector<uintptr_t> t = CallTargetsNear(secs, c, 0x100, 0x300);
        char line[512]; size_t used = 0; line[0] = '\0'; size_t listed = 0;
        for (uintptr_t d : t) {
            if (listed++ >= 10) break;
            used += (size_t)snprintf(line + used, sizeof(line) - used, " %llx", (unsigned long long)d);
            if (used + 16 >= sizeof(line)) break;
        }
        Log("  helper caller %llx; nearby call targets:%s", (unsigned long long)c, line);
    }
    std::vector<uintptr_t> upd = FindCallersOf(secs, kMarkerUpdateFnRva);
    Log("calls to marker-update fn rva %llx: %zu", (unsigned long long)kMarkerUpdateFnRva, upd.size());
    shown = 0;
    for (uintptr_t c : upd) {
        if (shown++ >= 4) break;
        constexpr size_t kBack = 0x1C0, kFwd = 0x60;
        std::vector<uint8_t> code(kBack + kFwd);
        if (c < kBack || !ReadBytes((void*)(g_base + c - kBack), code.data(), code.size())) continue;
        Log("  update caller at rva %llx. code dump (rva: bytes), window starts at %llx:", (unsigned long long)c, (unsigned long long)(c - kBack));
        for (size_t off = 0; off < code.size(); off += 32) {
            char hex[128]; Hex(&code[off], (code.size() - off < 32) ? (code.size() - off) : 32, hex, sizeof(hex));
            Log("    %llx: %s", (unsigned long long)(c - kBack + off), hex);
        }
    }
    Log("--- end diagnostics ---");
}

// Find every occurrence of `pat` (0 in `mask` = wildcard byte) in executable code.
static std::vector<uintptr_t> FindPattern(const std::vector<Range>& secs, const uint8_t* pat, const uint8_t* mask, size_t len) {
    constexpr size_t kChunk = 0x100000;
    std::vector<uintptr_t> found; std::vector<uint8_t> buf(kChunk + len + 8);
    for (const Range& sec : secs) {
        for (size_t off = 0; off < sec.size; off += kChunk) {
            const size_t n = (sec.size - off < kChunk + len) ? (sec.size - off) : (kChunk + len);
            if (n < len || !ReadBytes((void*)(g_base + sec.rva + off), buf.data(), n)) continue;
            for (size_t i = 0; i < kChunk && i + len <= n; ++i) {
                bool ok = true;
                for (size_t j = 0; j < len; ++j) if (mask[j] != 0 && buf[i + j] != pat[j]) { ok = false; break; }
                if (ok) found.push_back(sec.rva + off + i);
            }
        }
    }
    return found;
}
// Shape of the loop-count call site. The call is at offset 3.
constexpr uint8_t kLoopPat[17]  = { 0x4C, 0x8B, 0xF8, 0xE8, 0, 0, 0, 0, 0x44, 0x8B, 0xF0, 0x33, 0xFF, 0x85, 0xC0, 0x7E, 0 };
constexpr uint8_t kLoopMask[17] = { 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0 };

// The fixed address did not match. Find the real site by structure.
static bool ScanAndPatch(Site& s) {
    Log("%s: fixed address did not match, scanning the executable for the call...", s.name);
    const std::vector<Range> secs = ExecutableSections();
    if (s.use_loop_pattern) {
        const std::vector<uintptr_t> hits = FindPattern(secs, kLoopPat, kLoopMask, sizeof(kLoopPat));
        Log("%s: code-pattern search found %zu match(es)", s.name, hits.size());
        if (hits.size() == 1) {
            const uintptr_t site = hits[0] + 3;  // the E8 inside the pattern
            uint8_t cur[5] = {};
            if (ReadBytes((void*)(g_base + site), cur, 5) && cur[0] == 0xE8) {
                int32_t rel = 0; memcpy(&rel, &cur[1], 4);
                const int64_t tgt = (int64_t)site + 5 + rel;
                Log("%s: loop-count call at rva %llx currently targets rva %s%llx%s", s.name, (unsigned long long)site, tgt < 0 ? "-" : "",
                    (unsigned long long)(tgt < 0 ? -tgt : tgt),
                    (uintptr_t)tgt == kHelperRva ? " (original helper)" : " (NOT the original helper: another mod redirected this call; replacing it for the map loop only)");
                if (PatchAt(s, site, cur) == R::Patched) return true;
            }
            Log("%s: pattern matched but patching failed", s.name);
        }
    }
    const std::vector<uintptr_t> callers = FindCallersOf(secs, kHelperRva);
    std::vector<uintptr_t> candidates;
    for (uintptr_t c : callers) {
        bool taken = false;  // already used by another of our sites
        for (const Site& o : g_sites) if (&o != &s && (o.rva == c || o.patched_rva == c)) taken = true;
        if (taken) continue;
        for (uintptr_t d : CallTargetsNear(secs, c, 0x200, 0x400)) if (d == kMarkerUpdateFnRva) { candidates.push_back(c); break; }
    }
    Log("%s: %zu call(s) to the helper, %zu next to the marker-update function", s.name, callers.size(), candidates.size());
    for (uintptr_t c : candidates) Log("  candidate rva %llx", (unsigned long long)c);
    if (candidates.size() == 1) {
        const uintptr_t c = candidates[0];
        uint8_t cur[5] = {};
        if (ReadBytes((void*)(g_base + c), cur, 5)) {
            // PatchAt compares against `expected`; the bytes we just read are a verified call to the helper, so pass them as the expectation.
            R r = PatchAt(s, c, cur);
            if (r == R::Patched) return true;
        }
        Log("%s: FAILED to patch the candidate", s.name);
        return false;
    }
    Log("%s: FAILED, could not identify the site safely (need exactly 1 candidate). Nothing was changed for it.", s.name);
    LogDiagnostics(secs, callers);
    return false;
}

static void ApplySkipMarkerUpdate() {
    const std::vector<Range> secs = ExecutableSections();
    const std::vector<uintptr_t> callers = FindCallersOf(secs, kMarkerUpdateFnRva);
    if (callers.size() != 1) { Log("SkipMarkerUpdate: FAILED, expected exactly 1 caller of the marker-update function, found %zu", callers.size()); return; }
    uint8_t* target = (uint8_t*)(g_base + callers[0]);
    uint8_t cur[5] = {};
    if (!ReadBytes(target, cur, 5)) { Log("SkipMarkerUpdate: FAILED, cannot read call site"); return; }
    if (memcmp(cur, kXorEaxNops, 5) == 0) { Log("SkipMarkerUpdate: already applied at rva %llx", (unsigned long long)callers[0]); return; }
    if (cur[0] != 0xE8 || !WriteBytes(target, kXorEaxNops, 5)) { Log("SkipMarkerUpdate: FAILED to write at rva %llx", (unsigned long long)callers[0]); return; }
    g_skip_rva = callers[0]; memcpy(g_skip_orig, cur, 5);
    Log("SkipMarkerUpdate: OK  rva=%llx  call to marker-update function removed", (unsigned long long)callers[0]);
}

// Puts the original bytes back, but only if the site still holds OUR replacement (never overwrite what someone else wrote since).
static void RestoreAll() {
    std::lock_guard<std::mutex> lk(g_mx);
    if (g_skip_rva != 0 && g_base != 0) {
        uint8_t* target = (uint8_t*)(g_base + g_skip_rva);
        uint8_t cur[5] = {};
        if (ReadBytes(target, cur, 5) && memcmp(cur, kXorEaxNops, 5) == 0) WriteBytes(target, g_skip_orig, 5);
    }
    for (Site& s : g_sites) {
        if (!s.applied_by_us || g_base == 0) continue;
        uint8_t* target = (uint8_t*)(g_base + s.patched_rva);
        uint8_t cur[5] = {};
        if (ReadBytes(target, cur, 5) && memcmp(cur, kMovEaxZero, 5) == 0) WriteBytes(target, s.original, 5);
    }
}

// Worker thread (never DllMain). The game's code may not be fully unpacked the instant we start, so keep checking for a while
// instead of failing on the first mismatch.
static DWORD WINAPI Worker(LPVOID) {
    Log("loading. HideRemoteMapMarkers=1 MapSkipMarkerUpdate=%d", g_skip_update ? 1 : 0);
    auto any_patched = []() {
        for (const Site& s : g_sites) if (s.done && (s.applied_by_us || s.patched_rva != 0)) return true;
        return false;
    };
    for (int attempt = 1; attempt <= kMaxAttempts && !g_stop; ++attempt) {
        bool all_done = true;
        for (Site& s : g_sites) {
            if (s.done) continue;
            std::lock_guard<std::mutex> lk(g_mx);
            const R r = PatchAt(s, s.rva, s.expected);
            if (r == R::Patched || r == R::Failed) { s.done = true; continue; }
            if (r == R::Mismatch) {
                ++s.mismatches;
                // Trust a mismatch once it is stable and the code is clearly loaded (another site already matched, or we have waited a long time).
                const bool code_ready = any_patched() || attempt >= 60;
                if (s.mismatches >= kConfirmMismatches && code_ready) {
                    s.done = true;
                    if (s.can_scan) {
                        ScanAndPatch(s);
                    } else {
                        char cur_txt[32], exp_txt[32]; uint8_t cur[5] = {};
                        ReadBytes((void*)(g_base + s.rva), cur, 5);
                        Hex(cur, 5, cur_txt, sizeof(cur_txt)); Hex(s.expected, 5, exp_txt, sizeof(exp_txt));
                        Log("%s: FAILED, unexpected bytes at rva %llx. current=[%s] expected=[%s]", s.name, (unsigned long long)s.rva, cur_txt, exp_txt);
                    }
                    continue;
                }
            }
            all_done = false;
        }
        if (all_done) {
            Log("Done after %d attempt(s).", attempt);
            if (g_skip_update && !g_stop) { std::lock_guard<std::mutex> lk(g_mx); ApplySkipMarkerUpdate(); }
            return 0;
        }
        for (int w = 0; w < 5 && !g_stop; ++w) Sleep(kRetryDelayMs / 5);
    }
    if (!g_stop) {
        Log("Gave up: at least one site could not be patched.");
        if (g_skip_update) { std::lock_guard<std::mutex> lk(g_mx); ApplySkipMarkerUpdate(); }
    }
    return 0;
}

static void Start() {
    const bool ok = (g_imageSize == kBuildSizeOfImage) && (g_timeDateStamp == kBuildTimeDateStamp);
    Log("build gate: base=%llX SizeOfImage=%X (need %X) TimeDateStamp=%X (need %X) -> %s", (unsigned long long)g_base, (unsigned)g_imageSize, kBuildSizeOfImage, g_timeDateStamp, kBuildTimeDateStamp, ok ? "OK" : "MISMATCH, doing nothing");
    if (!ok) return;
    g_skip_update = g_cfg.mapSkipMarkerUpdate;
    HANDLE t = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr);
    if (t) CloseHandle(t); else Log("CreateThread failed, nothing patched.");
}
}  // namespace maphide

static DWORD WINAPI IniWarnThread(LPVOID) {
    MessageBoxA(nullptr, g_iniWarnText.c_str(), "RewardManager", MB_OK | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND);
    return 0;
}
static DWORD WINAPI InitThread(LPVOID) {
    g_base = (uintptr_t)GetModuleHandleW(nullptr);
    LoadConfig();
    LogNow("---- RewardManager %s loaded. EnableHooks=%d Mode=%s LogLevel=%d MinDamage=%d CountAllies=%d TeamOffset=0x%X OwnerOffset=0x%X OwnerValue=%d DiagDeep=%d DropMode=%s DropTestBlockAll=%d DropFilter=%s Role=%s DropMinSharePercent=%d RuneMinSharePercent=%d DropStackTrace=%d PlayerDeathLog=%d ----",
           kVersion, (int)g_cfg.enableHooks, g_cfg.block ? "block" : "shadow", g_cfg.logLevel, g_cfg.minDamage, (int)g_cfg.countAllies, g_cfg.teamOffset, g_cfg.ownerOffset, g_cfg.ownerValue, (int)g_cfg.diagDeep,
           g_cfg.dropMode == 2 ? "block" : (g_cfg.dropMode == 1 ? "shadow" : "off"), (int)g_cfg.dropTestBlockAll, g_cfg.dropFilter ? "choice" : "all", g_cfg.role == 1 ? "client" : (g_cfg.role == 0 ? "host" : "auto"), g_cfg.dropMinShare, g_cfg.runeMinShare, (int)g_cfg.dropStackTrace, (int)g_cfg.playerDeathLog);
    LogNow("  PvP: PvpDropMode=%s FinalMarkerState=%d PvpWindowSeconds=%d PvpMinDamage=%d PvpDropForceKeep=%d PvpDropLot=%d PvpSpawnP5=%d PvpSpawnP6=%d PvpSpawnP7=%d PvpClientSourceFix=%d PvpClientSlotOffset=%d ClientSkipHostSlot=%d", g_cfg.pvpMode == 2 ? "live" : (g_cfg.pvpMode == 1 ? "shadow" : "off"), g_cfg.finalMarkerState, g_cfg.pvpWindowSeconds, g_cfg.pvpMinDamage, (int)g_cfg.pvpDropForceKeep, g_cfg.pvpDropLot, g_cfg.pvpSpawnP5, g_cfg.pvpSpawnP6, g_cfg.pvpSpawnP7, (int)g_cfg.pvpClientSourceFix, g_cfg.pvpClientSlotOffset, (int)g_cfg.clientSkipHostSlot);
    LogNow("  ini: %s -> %s", g_cfg.iniPath.c_str(), !g_cfg.iniFound ? "NOT FOUND (every value is a default, hooks are OFF)"
           : (!g_cfg.iniHasEnableHooks ? "found, but it has no [Settings] / EnableHooks line (every value is a default, hooks are OFF)" : "found and read"));
    if (!g_cfg.iniFound || !g_cfg.iniHasEnableHooks) {
        g_iniWarnText = std::string("RewardManager: ") + (!g_cfg.iniFound ? "the settings file was NOT FOUND." : "the settings file has no [Settings] / EnableHooks line.")
                        + "\n\nExpected file:\n" + g_cfg.iniPath + "\n\nThe mod runs with defaults and all hooks are OFF (nothing is blocked or spawned).\nPut RewardManager.ini next to RewardManager.dll.";
        HANDLE wt = CreateThread(nullptr, 0, IniWarnThread, nullptr, 0, nullptr);   // own thread so the message box never blocks the start-up
        if (wt) CloseHandle(wt);
    }
    if (g_cfg.pvpMode == 2) LogNow("  PvP live: Role=%s. %s The role decides which machine spawns the player-death drop; every machine gates its own copy.", g_cfg.role == 0 ? "host" : (g_cfg.role == 1 ? "client" : "auto"), g_cfg.role == 2 ? "Auto: decided at runtime from the local slot (1 = host, 2+ = client), see the ROLE auto lines." : "Fixed by the ini.");

    // wait until the game's code is decrypted and matches the version these addresses were made for
    std::vector<uint8_t> addRunesSig, giveRunesSig;
    ParseHex("48 89 5C 24 08 57 48 83 EC 20 8B 79 6C", addRunesSig);
    ParseHex("40 53 55 56 57 41 56 48 83 EC 60", giveRunesSig);
    bool ready = false;
    for (int i = 0; i < 360 && !ready; ++i) {                // up to ~3 minutes
        ready = BytesMatch(g_base + rva::AddRunes, addRunesSig) && BytesMatch(g_base + rva::GiveRunes, giveRunesSig);
        if (!ready) Sleep(500);
    }
    if (!ready) {
        LogNow("Code check FAILED: the game's bytes at AddRunes/GiveRunes do not match. Wrong game version? Nothing hooked.");
        LogNow("  AddRunes  bytes: %s", HexDump(g_base + rva::AddRunes, 16).c_str());
        LogNow("  GiveRunes bytes: %s", HexDump(g_base + rva::GiveRunes, 16).c_str());
        return 0;
    }
    Sleep(3000);  // let the game settle

    // information for me: module info + the first bytes of ApplyHit (needed to verify it)
    IMAGE_DOS_HEADER dos{}; IMAGE_NT_HEADERS64 nt{};
    if (Rd(g_base, dos) && Rd(g_base + dos.e_lfanew, nt)) {
        g_imageSize = nt.OptionalHeader.SizeOfImage;
        g_timeDateStamp = nt.FileHeader.TimeDateStamp;
        LogNow("Module base=%llX SizeOfImage=%X TimeDateStamp=%X", (unsigned long long)g_base, nt.OptionalHeader.SizeOfImage, nt.FileHeader.TimeDateStamp);
    }
    LogNow("Code check OK (AddRunes and GiveRunes match).");
    LogNow("  ApplyHit  first 32 bytes: %s", HexDump(g_base + rva::ApplyHit, 32).c_str());
    LogNow("  GiveRunes first 16 bytes: %s", HexDump(g_base + rva::GiveRunes, 16).c_str());
    LogNow("  AddMapItem first 32 bytes: %s", HexDump(g_base + rva::AddMapItem, 32).c_str());
    LogNow("  EnemyDeathHandler first 32 bytes: %s", HexDump(g_base + rva::EnemyDeathHandler, 32).c_str());
    LogNow("  DpSpawner first 32 bytes: %s", HexDump(g_base + rva::DpSpawner, 32).c_str());
    LogNow("  EnemyDropFn first 32 bytes: %s", HexDump(g_base + rva::EnemyDropFn, 32).c_str());
    LogNow("  SpEffectCheck first 32 bytes: %s", HexDump(g_base + rva::SpEffectCheck, 32).c_str());

    if (!g_cfg.enableHooks) { LogNow("EnableHooks=0: dry run, nothing hooked."); return 0; }
    if (g_cfg.hideRemoteMapMarkers) maphide::Start(); else LogNow("MAPHIDE: HideRemoteMapMarkers=0, minimap untouched.");

    std::vector<uint8_t> applySig;
    if (!ParseHex(g_cfg.applyHitBytes, applySig)) {
        // Missing key: continue only on the known build (SizeOfImage 7C5D600) when ApplyHit really starts with the known sequence.
        std::vector<uint8_t> known;
        ParseHex("48 89 5C 24 20 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 50 FF FF FF 48 81 EC B0 01 00 00 0F", known);
        if (g_imageSize == kExpectedImageSize && !known.empty() && BytesMatch(g_base + rva::ApplyHit, known)) {
            LogNow("WARNING: ApplyHitBytes in the .ini is empty or invalid, but SizeOfImage and the ApplyHit prologue match the known build. Hooking anyway; please add the 'ApplyHit first 32 bytes' line to the .ini.");
            applySig = known;
        } else {
            LogNow("ApplyHitBytes in the .ini is empty or invalid and this is not the known build. Refusing to hook (copy the 'ApplyHit first 32 bytes' line from this log into the .ini).");
            return 0;
        }
    }
    if (!BytesMatch(g_base + rva::ApplyHit, applySig)) {
        LogNow("ApplyHit bytes do NOT match ApplyHitBytes in the .ini. Refusing to hook.");
        return 0;
    }

    if (MH_Initialize() != MH_OK) { LogNow("MH_Initialize failed."); return 0; }
    MH_STATUS s1 = MH_CreateHook((LPVOID)(g_base + rva::ApplyHit),  (LPVOID)&HookApplyHit,  (LPVOID*)&oApplyHit);
    MH_STATUS s2 = MH_CreateHook((LPVOID)(g_base + rva::GiveRunes), (LPVOID)&HookGiveRunes, (LPVOID*)&oGiveRunes);
    if (s1 != MH_OK || s2 != MH_OK) { LogNow("MH_CreateHook failed (%d, %d). Nothing enabled.", (int)s1, (int)s2); return 0; }
    bool dropHooked = false;
    if (g_cfg.dropMode != 0 || g_cfg.pvpDropShadow) {   // PvpDropShadow needs the AddMapItem hook for its entry log (it never skips anything by itself)
        if (g_imageSize != kExpectedImageSize) {
            LogNow("DropMode ignored: SizeOfImage %llX is not the build these addresses were made for (%llX).", (unsigned long long)g_imageSize, (unsigned long long)kExpectedImageSize);
        } else {
            MH_STATUS s3 = MH_CreateHook((LPVOID)(g_base + rva::AddMapItem), (LPVOID)&HookAddMapItem, (LPVOID*)&oAddMapItem);
            if (s3 == MH_OK) dropHooked = true; else LogNow("MH_CreateHook for AddMapItem failed (%d). Drops stay untouched.", (int)s3);
        }
    }
    bool deathHooked = false;
    if (g_cfg.playerDeathLog || g_cfg.pvpDropShadow) {
        if (g_imageSize != kExpectedImageSize) {
            LogNow("PlayerDeathLog death-handler hook skipped: SizeOfImage %llX is not the build these addresses were made for (%llX).", (unsigned long long)g_imageSize, (unsigned long long)kExpectedImageSize);
        } else {
            MH_STATUS s4 = MH_CreateHook((LPVOID)(g_base + rva::EnemyDeathHandler), (LPVOID)&HookDeath, (LPVOID*)&oDeath);
            if (s4 == MH_OK) deathHooked = true; else LogNow("MH_CreateHook for the death handler failed (%d). The other hooks still run.", (int)s4);
        }
    }
    bool enemyDropHooked = false;
    if (g_cfg.playerDeathLog && g_imageSize == kExpectedImageSize) {
        MH_STATUS s5 = MH_CreateHook((LPVOID)(g_base + rva::EnemyDropFn), (LPVOID)&HookEnemyDrop, (LPVOID*)&oEnemyDrop);
        if (s5 == MH_OK) enemyDropHooked = true; else LogNow("MH_CreateHook for the enemy drop function failed (%d). The other hooks still run.", (int)s5);
    }
    if (MH_EnableHook(MH_ALL_HOOKS) != MH_OK) { LogNow("MH_EnableHook failed."); return 0; }
    if (g_cfg.playerDeathLog) LogNow("PlayerDeathLog: enemy drop function (FUN_1403df550) log hook %s.", enemyDropHooked ? "installed (log only)" : "NOT installed");
    if (g_cfg.playerDeathLog || g_cfg.pvpDropShadow) LogNow("PlayerDeathLog/PvpDropShadow: death-handler hook %s.", deathHooked ? "installed (log only)" : "NOT installed");
    LogNow("Hooks installed. Mode=%s. Drops: %s.", g_cfg.block ? "BLOCK" : "shadow (log only)",
           !dropHooked ? "not hooked" : (g_cfg.dropMode == 2 ? "BLOCK" : "shadow (log only)"));
    return 0;
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = h;
        DisableThreadLibraryCalls(h);
        HANDLE t = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
        if (t) CloseHandle(t);
    } else if (reason == DLL_PROCESS_DETACH && reserved == nullptr) {   // explicit FreeLibrary only, not process exit
        maphide::g_stop = true;
        maphide::RestoreAll();
    }
    return TRUE;
}
