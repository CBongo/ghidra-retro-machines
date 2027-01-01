-- Blaster Master (U), Mesen 2: log the writes to $D3, and the bank that the four unexplained
-- restores take from it (bead grm-lrdv).
-- Answered 2027-01-01: not only 0, 4 and 6. $E9BB saved bank 2, and $E304 then switched to it.
--
-- Use: load the game, open Debug > Script Window, open this file, press Run, then play through
-- a side-view area, an overhead area, a door between them, and the pause screen. The log is in the
-- script window; the game picture shows a summary. Nothing in the game is changed.
--
--   WRITE  a store to $D3: old value -> new value, $DB (the live bank), and where the store is.
--          The game stores the same value many times a frame: a write that repeats the one before
--          it is counted in the summary, but not logged again
--   USE    one of the four places is about to switch to the bank in $D3; logged the first time
--          each place uses each value
--   <<<<   the value is not 0, 4 or 6 (0 is normal at the title and on the pause screen)

local writers = {
	[0xc251] = "start, stores 0",
	[0xc267] = "start, clears RAM",
	[0xc9ba] = "area type, stores 4 or 6",
	[0xe692] = "stores A",
	[0xe9bb] = "save of $DB",
	[0xe9d5] = "save of $DB",
}
-- the LDA $D3 / switch pairs, by the address of the JMP or JSR $E61B
local users = { 0xcc6a, 0xdf0c, 0xe304, 0xf026 }

local RAM = emu.memType.nesDebug -- reads without side effects
local written = {} -- value -> number of writes
local used = {}    -- place -> value -> number of uses
local last = "no write yet"
local lastLine = nil
local odd = nil    -- the last unexpected event

local function isExpected(value)
	return value == 0 or value == 4 or value == 6
end

local function onWrite(address, value)
	written[value] = (written[value] or 0) + 1
	local expected = isExpected(value)

	-- Remove the two dashes on the next line to log only the unexpected values:
	-- if expected then return end

	local state = emu.getState()
	local at = state["cpu.pc"] - 2 -- the PC is already past the two-byte STA $D3
	last = string.format("%d -> %d at $%04X", emu.read(0xd3, RAM), value, at)
	if not expected then odd = "WRITE " .. last end
	local line = string.format("WRITE %s  $DB=%d  (%s)%s", last, emu.read(0xdb, RAM),
		writers[at] or "not a known store", expected and "" or "  <<<<")
	if line == lastLine then return end
	lastLine = line
	emu.log(string.format("frame %6d  %s", state["frameCount"], line))
end

local function onUse(address)
	local value = emu.read(0xd3, RAM)
	used[address] = used[address] or {}
	local count = (used[address][value] or 0) + 1
	used[address][value] = count
	if count > 1 then return end
	local expected = isExpected(value)
	emu.log(string.format("frame %6d  USE   $%04X switches to bank %d%s",
		emu.getState()["frameCount"], address, value, expected and "" or "  <<<<"))
	if not expected then odd = string.format("USE %d at $%04X", value, address) end
end

local function tally(counts)
	local values = {}
	for value in pairs(counts or {}) do values[#values + 1] = value end
	table.sort(values)
	for i, value in ipairs(values) do values[i] = value .. " (x" .. counts[value] .. ")" end
	return #values > 0 and table.concat(values, "  ") or "-"
end

local function draw()
	local y = 10
	local function text(s, color)
		emu.drawString(8, y, s, color or 0xffffff, 0x40000000)
		y = y + 9
	end
	text("$D3 = " .. emu.read(0xd3, RAM) .. "   $DB = " .. emu.read(0xdb, RAM))
	text("last: " .. last)
	text("written: " .. tally(written))
	for _, address in ipairs(users) do
		text(string.format("$%04X: %s", address, tally(used[address])))
	end
	if odd then text("UNEXPECTED " .. odd, 0xff4040) end
end

emu.addMemoryCallback(onWrite, emu.callbackType.write, 0xd3)
for _, address in ipairs(users) do
	emu.addMemoryCallback(onUse, emu.callbackType.exec, address)
end
emu.addEventCallback(draw, emu.eventType.endFrame)
emu.log("Watching $D3. Play both kinds of area, the doors between them, and the pause screen.")
