--[[
    ╔══════════════════════════════════════════════════════════════════╗
    ║  LURAPH / LUAARMOR / HUB SCRIPT DUMPER  v1.0                     ║
    ║  Companion untuk Claude Luraph Deobfuscator                      ║
    ╚══════════════════════════════════════════════════════════════════╝

    CARA PAKAI:
      1. Jalankan script INI dulu di executor kamu
      2. Jalankan target hub / script yang mau dicapture
      3. File dump tersimpan di workspace/luraph_capture/
      4. Ambil file .txt dari situ, kirim ke Claude buat deobfuscate

    YANG DI-CAPTURE:
      - loadstring(source) / load(source)     → target utama
      - game:HttpGet(url) / syn.request        → raw script dari remote
      - string.dump(function)                  → bytecode output (opsional)

    TESTED EXECUTORS:
      Mobile: Arceus X, Delta, Codex, Fluxus
      Desktop: Krnl, Synapse X, Script-Ware
      Apapun yang punya hookfunction + writefile harusnya jalan.

    LIMITATIONS:
      - Kalau target pakai custom VM tanpa lewat loadstring/load (rare),
        hook ini tidak dapat. Workaround: pakai HttpGet hook aja — raw
        remote script biasanya tetap lewat situ.
      - Anti-hook check ada di beberapa script komersial — kalau target
        refuse to run setelah hook pasang, comment CONFIG.use_hookfunction
        ke false (fallback global-replace, lebih visible tapi kadang lolos).
--]]

--═══════════════ CONFIGURATION ═════════════════════════════════════════
local CONFIG = {
    output_dir         = "luraph_capture",
    hook_loadstring    = true,
    hook_load          = true,
    hook_httpget       = true,
    hook_httpgetasync  = true,
    hook_syn_request   = true,     -- Synapse/Krnl/Fluxus style
    hook_request_fn    = true,     -- generic `request` global
    hook_string_dump   = false,    -- biasanya noise, enable kalau perlu
    use_hookfunction   = true,     -- false = pakai global replacement
    print_to_console   = true,
    min_source_length  = 20,       -- skip capture super pendek (junk)
    max_source_length  = 15 * 1024 * 1024,  -- 15MB cap
    auto_stop_after    = 0,        -- 0 = tak terbatas, >0 = stop setelah N capture
    write_summary      = true,     -- bikin _SUMMARY.txt di akhir
}

--═══════════════ DETECT EXECUTOR ═══════════════════════════════════════
local function detect_executor()
    if identifyexecutor then
        local a, b = pcall(identifyexecutor)
        if a then return tostring(b) end
    end
    if syn      then return "Synapse X" end
    if KRNL_LOADED or getgenv().KRNL_LOADED then return "Krnl" end
    if fluxus   then return "Fluxus" end
    if pebc_execute then return "ProtoSmasher" end
    if secure_load  then return "Sentinel" end
    if is_sirhurt_closure then return "SirHurt" end
    -- Mobile fingerprints
    if getgenv().Arceus    then return "Arceus X" end
    if getgenv().DELTA     or getgenv().delta_require then return "Delta" end
    if getgenv().Codex     then return "Codex" end
    return "Unknown"
end

local EXECUTOR = detect_executor()

--═══════════════ API COMPATIBILITY SHIMS ═══════════════════════════════
local _writefile  = writefile or (syn and syn.write_file) or function() end
local _readfile   = readfile  or (syn and syn.read_file)  or function() return nil end
local _isfile     = isfile    or function() return false end
local _makefolder = makefolder or (syn and syn.make_folder) or function() end
local _hookfunction = hookfunction or hookfunc or (syn and syn.hook_function) or nil
local _getgenv    = getgenv or function() return _G end

if not writefile then
    warn("[DUMPER] WARNING: writefile unavailable — captures hanya akan ke console/getgenv")
end

if CONFIG.use_hookfunction and not _hookfunction then
    warn("[DUMPER] WARNING: hookfunction unavailable — fallback ke global replacement")
    CONFIG.use_hookfunction = false
end

-- Make output folder
pcall(_makefolder, CONFIG.output_dir)

--═══════════════ STATE ═════════════════════════════════════════════════
local STATE = {
    captures = {},        -- list of capture metadata
    count = 0,
    start_time = os.time(),
    stopped = false,
}

-- Expose to getgenv so user bisa access dari executor console
_getgenv().LURAPH_DUMPER = STATE

--═══════════════ UTILITIES ═════════════════════════════════════════════

-- Simple FNV-1a hash
local function fnv1a(s)
    if type(s) ~= "string" then return "00000000" end
    local h = 2166136261
    for i = 1, math.min(#s, 65536) do
        h = bit32.bxor(h, string.byte(s, i))
        h = (h * 16777619) % 0x100000000
    end
    return string.format("%08x", h)
end

-- Sanitize chunkname for filename
local function clean_name(s)
    if type(s) ~= "string" then return "anon" end
    s = s:gsub("[^%w%-_]", "_"):sub(1, 40)
    if s == "" then return "anon" end
    return s
end

-- Detect signature/obfuscator from source content
local function detect_signature(src)
    if type(src) ~= "string" or #src < 4 then return "non_string" end

    -- Raw bytecode
    if src:sub(1, 4) == "\27Lua" then return "RAW_BYTECODE (Lua 5.x compiled)" end

    -- Luraph markers — verified against our deobfuscator
    -- (see decoders/lph_decoder.py and core/fingerprint.py)
    if src:find("LPH|", 1, true) then return "LURAPH_v11.x (LPH| + G marker)" end
    if src:find("LPH+", 1, true) then return "LURAPH_v13.x (LPH+ + H marker)" end
    -- Generic Luraph author marker (all versions)
    if src:find("by memcorrupt", 1, true) then
        -- Try to disambiguate by secondary patterns
        if src:find("return(function(", 1, true) and #src > 5000 then
            return "LURAPH_v14.x (state_machine suspected)"
        end
        if src:find("G=({})", 1, true) and src:find("continue;", 1, true) then
            return "LURAPH_v11.3 (G+continue markers)"
        end
        return "LURAPH_unknown_version (memcorrupt marker)"
    end

    -- LuaArmor markers (different obfuscator, sometimes used before Luraph)
    if src:find("luaarmor", 1, true) or src:find("LuaArmor", 1, true) then
        return "LUAARMOR"
    end

    -- v14.x state machine pattern — even without memcorrupt marker
    if src:find("return(function(", 1, true)
       and src:find("while true do", 1, true)
       and #src > 5000 then
        return "LURAPH_v14.x (state_machine suspected)"
    end

    -- v11.3 without memcorrupt marker
    if src:find("G=({})", 1, true) and src:find("continue;", 1, true) then
        return "LURAPH_v11.3_candidate (G+continue)"
    end

    -- Common obfuscator idiom: giant string + loadstring
    if src:find("loadstring", 1, true) and #src > 50000 then
        return "OBFUSCATED_UNKNOWN (big+loadstring)"
    end

    -- Heuristic: high-entropy blob
    local printable = 0
    for i = 1, math.min(#src, 1024) do
        local b = string.byte(src, i)
        if b >= 32 and b < 127 then printable = printable + 1 end
    end
    local ratio = printable / math.min(#src, 1024)
    if ratio < 0.7 then return "HIGH_ENTROPY (binary/encoded)" end

    if #src > 10000 then return "PLAIN_LUA (large)" end
    return "PLAIN_LUA"
end

-- Get caller info
local function caller_info(level)
    local ok, info = pcall(debug.getinfo, level + 1, "Sln")
    if not ok or not info then return "unknown" end
    local src = (info.short_src or info.source or "?")
    src = src:gsub("^=", ""):gsub("^@", "")
    if #src > 60 then src = "..." .. src:sub(-57) end
    return string.format("%s:%s:%s",
        src,
        tostring(info.currentline or "?"),
        tostring(info.name or "anon"))
end

--═══════════════ CAPTURE CORE ══════════════════════════════════════════
local function do_capture(source, hook_type, extra_info)
    if STATE.stopped then return end
    if CONFIG.auto_stop_after > 0 and STATE.count >= CONFIG.auto_stop_after then
        STATE.stopped = true
        return
    end

    -- Don't capture non-string (like function passed to load())
    -- but DO note it happened.
    local src_type = type(source)
    local len = (src_type == "string") and #source or 0

    if src_type == "string" and len < CONFIG.min_source_length then return end
    if src_type == "string" and len > CONFIG.max_source_length then
        if CONFIG.print_to_console then
            print(string.format("[DUMPER] SKIP: source too big (%d bytes)", len))
        end
        return
    end

    STATE.count = STATE.count + 1
    local idx = STATE.count
    local sig = (src_type == "string") and detect_signature(source) or "not_string"
    local hash = (src_type == "string") and fnv1a(source) or "no_hash"
    local ts = os.time()
    local ts_str = os.date("%Y%m%d_%H%M%S", ts)

    local name_hint = clean_name(extra_info and extra_info.name)
    local filename = string.format("%s/capture_%03d_%s_%s_%s.txt",
        CONFIG.output_dir, idx, ts_str, name_hint, hash)

    local header = string.format([[-- ╔════════════════════════════════════════════════════════════╗
-- ║  LURAPH/LUAARMOR CAPTURE — DUMPER v1.0                     ║
-- ╠════════════════════════════════════════════════════════════╣
-- ║  Capture Index : %-4d                                        ║
-- ║  Timestamp     : %-42s  ║
-- ║  Executor      : %-42s  ║
-- ║  Hook Source   : %-42s  ║
-- ║  Caller        : %-42s  ║
-- ║  Length        : %-10d bytes                                ║
-- ║  Signature     : %-42s  ║
-- ║  Hash (FNV-1a) : %-42s  ║
-- ║  Chunkname     : %-42s  ║
-- ╚════════════════════════════════════════════════════════════╝
--
-- Kirim file ini ke Claude, bilang "deobfuscate ini" (atau "lanjut sesi N")
-- Claude handle: Luraph v11.x, v13.x (partial), v14.x (WIP)
--

]],
        idx,
        os.date("%Y-%m-%d %H:%M:%S", ts),
        EXECUTOR,
        hook_type,
        (extra_info and extra_info.caller) or "unknown",
        len,
        sig,
        hash,
        (extra_info and extra_info.name) or "(none)"
    )

    local body
    if src_type == "string" then
        body = source
    else
        body = string.format("-- [NON-STRING SOURCE captured: type=%s, tostring=%s]",
            src_type, tostring(source))
    end

    pcall(_writefile, filename, header .. body)

    local meta = {
        index = idx,
        hook = hook_type,
        timestamp = ts,
        length = len,
        signature = sig,
        hash = hash,
        filename = filename,
        chunkname = extra_info and extra_info.name,
        caller = extra_info and extra_info.caller,
    }
    STATE.captures[idx] = meta

    if CONFIG.print_to_console then
        print(string.format("[DUMPER] #%03d %-10s %-35s %7d bytes → %s",
            idx, hook_type, sig, len, filename))
    end
end

--═══════════════ HOOK INSTALLATION ═════════════════════════════════════

-- Keep originals
local _orig_loadstring = loadstring
local _orig_load       = load
local _orig_str_dump   = string.dump

-- Helper to apply hook
local function apply_hook(target_fn, new_fn, global_name, parent_tbl)
    if CONFIG.use_hookfunction and _hookfunction then
        local ok, old = pcall(_hookfunction, target_fn, new_fn)
        if ok then return old end
    end
    -- Fallback: global replacement
    if parent_tbl and global_name then
        parent_tbl[global_name] = new_fn
    else
        _getgenv()[global_name] = new_fn
    end
    return target_fn
end

-- ───── Hook loadstring ─────
if CONFIG.hook_loadstring and _orig_loadstring then
    local new_loadstring = function(source, chunkname, ...)
        do_capture(source, "loadstring", {
            name = chunkname,
            caller = caller_info(2),
        })
        return _orig_loadstring(source, chunkname, ...)
    end
    _orig_loadstring = apply_hook(loadstring, new_loadstring, "loadstring") or _orig_loadstring
end

-- ───── Hook load ─────
if CONFIG.hook_load and _orig_load then
    local new_load = function(source, chunkname, mode, env, ...)
        -- load() accepts string OR function (that returns chunks)
        -- If function, we'd need to call it to get string, but that consumes
        -- the iterator. Just note the type.
        if type(source) == "function" then
            do_capture("[function-based load(): see loadstring hook for content]",
                "load(fn)", { name = chunkname, caller = caller_info(2) })
        else
            do_capture(source, "load", {
                name = chunkname,
                caller = caller_info(2),
            })
        end
        return _orig_load(source, chunkname, mode, env, ...)
    end
    _orig_load = apply_hook(load, new_load, "load") or _orig_load
end

-- ───── Hook string.dump ─────
if CONFIG.hook_string_dump and _orig_str_dump then
    local new_dump = function(fn, strip, ...)
        local ok, result = pcall(_orig_str_dump, fn, strip, ...)
        if ok and type(result) == "string" then
            do_capture(result, "string.dump", {
                name = "bytecode_dump",
                caller = caller_info(2),
            })
        end
        if ok then return result end
        error(result, 2)
    end
    if CONFIG.use_hookfunction and _hookfunction then
        pcall(_hookfunction, string.dump, new_dump)
    else
        string.dump = new_dump
    end
end

-- ───── Hook game:HttpGet / HttpGetAsync ─────
if CONFIG.hook_httpget or CONFIG.hook_httpgetasync then
    local ok, game_mt = pcall(function() return getrawmetatable(game) end)
    if ok and game_mt then
        -- Hook via __namecall (method dispatch in Roblox)
        local _orig_namecall
        local namecall_hook = function(self, ...)
            local method = getnamecallmethod and getnamecallmethod()
            if method == "HttpGet" or method == "HttpGetAsync" then
                local args = {...}
                local url = args[1]
                local result = _orig_namecall(self, ...)
                if type(result) == "string" and #result > CONFIG.min_source_length then
                    do_capture(result, method, {
                        name = tostring(url):gsub("https?://",""):sub(1, 40),
                        caller = caller_info(2),
                    })
                end
                return result
            end
            return _orig_namecall(self, ...)
        end

        if setreadonly or make_writeable then
            pcall(setreadonly or make_writeable, game_mt, false)
        end

        if _hookfunction and game_mt.__namecall then
            _orig_namecall = _hookfunction(game_mt.__namecall, namecall_hook)
        end

        if setreadonly or make_readonly then
            pcall(setreadonly or make_readonly, game_mt, true)
        end
    end
end

-- ───── Hook syn.request / request / http.request (text-body responses) ─────
local function hook_request_like(fn_ref, label)
    if type(fn_ref) ~= "function" then return end
    local new_fn = function(opts, ...)
        local resp = fn_ref(opts, ...)
        local body = type(resp) == "table" and (resp.Body or resp.body) or nil
        if type(body) == "string" and #body > CONFIG.min_source_length then
            local url = type(opts) == "table" and (opts.Url or opts.url) or "?"
            do_capture(body, label, {
                name = tostring(url):gsub("https?://",""):sub(1, 40),
                caller = caller_info(2),
            })
        end
        return resp
    end
    return new_fn
end

if CONFIG.hook_syn_request and syn and syn.request then
    local h = hook_request_like(syn.request, "syn.request")
    if h then
        if _hookfunction then pcall(_hookfunction, syn.request, h)
        else syn.request = h end
    end
end

if CONFIG.hook_request_fn then
    local r = _getgenv().request or _getgenv().http_request or _getgenv().http and _getgenv().http.request
    if r then
        local h = hook_request_like(r, "request")
        if h then
            if _hookfunction then pcall(_hookfunction, r, h)
            else _getgenv().request = h end
        end
    end
end

--═══════════════ PUBLIC API (lewat getgenv().LURAPH_DUMPER) ════════════

function STATE:stop()
    self.stopped = true
    print("[DUMPER] Stopped. Total captures:", self.count)
    if CONFIG.write_summary then self:write_summary() end
end

function STATE:status()
    print(string.format("[DUMPER] Active=%s, Captures=%d, Elapsed=%ds",
        tostring(not self.stopped), self.count, os.time() - self.start_time))
    for i, m in ipairs(self.captures) do
        print(string.format("  #%03d %-12s %-35s %7d bytes  %s",
            m.index, m.hook, m.signature, m.length, m.filename or "(no file)"))
    end
end

function STATE:write_summary()
    local lines = {
        "═══════════════════════════════════════════════════════════════════",
        "  LURAPH DUMPER — SUMMARY",
        "═══════════════════════════════════════════════════════════════════",
        "",
        string.format("Executor     : %s", EXECUTOR),
        string.format("Started      : %s", os.date("%Y-%m-%d %H:%M:%S", self.start_time)),
        string.format("Ended        : %s", os.date("%Y-%m-%d %H:%M:%S")),
        string.format("Total captures: %d", self.count),
        "",
        "─── Captures ──────────────────────────────────────────────────────",
    }
    for i, m in ipairs(self.captures) do
        table.insert(lines, string.format(
            "#%03d | %-12s | %-35s | %7d bytes | %s | %s",
            m.index, m.hook, m.signature, m.length, m.hash or "",
            m.filename or "(no file)"))
    end
    table.insert(lines, "")
    table.insert(lines, "Instruksi: kirim file capture_*.txt ke Claude.")
    table.insert(lines, "Signature LURAPH_* bisa langsung di-deobfuscate.")
    table.insert(lines, "Signature PLAIN_LUA berarti sudah siap baca.")

    local summary = table.concat(lines, "\n")
    pcall(_writefile, CONFIG.output_dir .. "/_SUMMARY.txt", summary)
    if CONFIG.print_to_console then print("[DUMPER] Summary ditulis ke " .. CONFIG.output_dir .. "/_SUMMARY.txt") end
end

-- Auto-write summary on Roblox shutdown (best-effort)
pcall(function()
    game:BindToClose(function()
        if not STATE.stopped then STATE:write_summary() end
    end)
end)

--═══════════════ STARTUP BANNER ════════════════════════════════════════
print("╔══════════════════════════════════════════════════════════════╗")
print(string.format("║ LURAPH DUMPER v1.0 aktif pada %-32s ║", EXECUTOR))
print("║ Capture otomatis: loadstring, load, HttpGet, syn.request     ║")
print(string.format("║ Output folder: workspace/%-35s  ║", CONFIG.output_dir))
print("║                                                              ║")
print("║ Kontrol dari console:                                        ║")
print("║   getgenv().LURAPH_DUMPER:status()       — lihat captures   ║")
print("║   getgenv().LURAPH_DUMPER:stop()         — stop + summary   ║")
print("║   getgenv().LURAPH_DUMPER:write_summary()                    ║")
print("║                                                              ║")
print("║ Sekarang jalankan target hub/script kamu.                   ║")
print("╚══════════════════════════════════════════════════════════════╝")
