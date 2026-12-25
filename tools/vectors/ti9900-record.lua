-- Runs the cases of ti9900-vectors.py on MAME's TMS9900 and logs what each one did to the bus
-- (bead grm-1.12.3). Started by that script; TI9900_IN and TI9900_OUT name the two files.
--
-- The script supplies all of memory: a read tap replaces the data of every read, a write tap keeps
-- every write. The console's own memory is never used. The processor loads each case's state with
-- RTWP and gives it back with XOP 1, whose one-word form >2C40 fills the code block of a case, so
-- that wherever the instruction goes the state is stored next. Nothing sets a register from Lua.

local machine = manager.machine
local cpu = machine.devices[":maincpu"]
local program = cpu.spaces["program"]
local cru = cpu.spaces["cru"]

local TRAP = 0x2c40            -- XOP R0,1
local HARNESS = 0xf800         -- everything from here up belongs to this script
local LOOP = 0xf820
local MAILBOX = 0xfb00         -- read once per case
local LOAD = 0xfa00            -- workspace that RTWP leaves
local SAVE = 0xf900            -- workspace that XOP 1 enters

local fixed = {}
local function code(at, words)
	for i, w in ipairs(words) do fixed[at + 2 * (i - 1)] = w end
end
-- LIMI 0; LWPI; CLR R12; SBZ 0-3 (no interrupt from the 9901); JMP to LOOP
code(HARNESS, { 0x0300, 0, 0x02e0, LOAD, 0x04cc, 0x1e00, 0x1e01, 0x1e02, 0x1e03, 0x0460, LOOP })
code(LOOP, { 0x02e0, LOAD, 0xc020, MAILBOX, 0x0380 }) -- LWPI; MOV @MAILBOX,R0; RTWP

local input = assert(io.open(os.getenv("TI9900_IN"), "r"))
local output = assert(io.open(os.getenv("TI9900_OUT"), "w"))

local started, active, current = false, false, nil
local mem, seen, log, block, salt

local EDGES = { 0, 1, 0x7fff, 0x8000, 0xffff, 0x00ff, 0xff00, 0x0080, 0x8080, 0x7f7f, 0x0100, 2 }

-- What memory holds where the case does not say: the trap in the code block, else made-up data.
local function fill(at)
	if at & 0xfc00 == block then return TRAP end
	local h = ((at * 40503 + salt * 30011) ~ (salt >> 3)) & 0xffffff
	h = (h * 69069 + 12345) & 0xffffff
	if h & 3 == 0 then return EDGES[(h >> 8) % #EDGES + 1] end
	return (h >> 6) & 0xffff
end

local function finish()
	output:write(string.format("%s %04x %04x %04x%s\n", current, fixed[SAVE + 26],
		(fixed[SAVE + 28] - 2) & 0xffff, fixed[SAVE + 30], table.concat(log)))
end

local function nextCase()
	if current then finish() end
	local line = input:read("l")
	if not line then
		output:write("END\n")
		output:close()
		current = nil
		machine:exit()
		return
	end
	local words = {}
	for w in line:gmatch("%S+") do words[#words + 1] = w end
	current = words[1]
	fixed[LOAD + 26] = tonumber(words[2], 16)
	fixed[LOAD + 28] = tonumber(words[3], 16)
	fixed[LOAD + 30] = tonumber(words[4], 16)
	salt = tonumber(words[5], 16)
	block = fixed[LOAD + 28] & 0xfc00
	mem, seen, log = {}, {}, {}
	for i = 6, #words do
		local a, v = words[i]:match("(%x+)=(%x+)")
		mem[tonumber(a, 16)] = tonumber(v, 16)
	end
	active = true
end

READ_TAP = program:install_read_tap(0, 0xffff, "ti9900r", function(at, data, mask)
	if not started then -- whatever the console is doing, this is B @HARNESS
		if at == 0x0462 then return HARNESS end
		if at == HARNESS then started = true return fixed[at] end
		return 0x0460
	end
	if at >= HARNESS then
		if at == MAILBOX then nextCase() return 0 end
		return fixed[at] or 0
	end
	if not active then return 0 end
	if at == 0x44 then active = false return SAVE end
	if at == 0x46 then return LOOP end
	local v = mem[at]
	if not v then
		v = fill(at)
		mem[at] = v
		if v == TRAP and at & 0xfc00 == block then return v end
	end
	if not seen[at] then
		seen[at] = true
		log[#log + 1] = string.format(" r%04x=%04x", at, v)
	end
	return v
end)

WRITE_TAP = program:install_write_tap(0, 0xffff, "ti9900w", function(at, data, mask)
	if at >= HARNESS then
		fixed[at] = data
	elseif active then
		mem[at] = data
		seen[at] = true
		log[#log + 1] = string.format(" w%04x=%04x", at, data)
	end
end)

-- After 0x44 is read the vector's second word is still wanted
local vector = program:install_read_tap(0x46, 0x47, "ti9900v", function(at, data, mask)
	if started and not active then return LOOP end
end)
VECTOR_TAP = vector

CRU_READ = cru:install_read_tap(0, cru.address_mask, "ti9900cr", function(at, data, mask)
	if active then
		local v = fill((at * 2) & 0x3ffe) & 1
		log[#log + 1] = string.format(" i%04x=%x/%x", at, v, mask)
		return v
	end
end)
CRU_WRITE = cru:install_write_tap(0, cru.address_mask, "ti9900cw", function(at, data, mask)
	if active then log[#log + 1] = string.format(" o%04x=%x/%x", at, data, mask) end
end)
