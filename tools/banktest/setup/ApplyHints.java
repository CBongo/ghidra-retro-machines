/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
// Applies a small hint file of pre-analysis listing edits (bead grm-2a2a.9). Before this, every
// "what if this byte were code / this were a function / this context bit were set" experiment
// was its own hand-written throwaway prescript (grm-t3n, grm-135j, grm-qp5x.2, grm-vrkk.10).
// This is the one reusable form: write the edits in a file, run any row with them.
//
// MUST RUN AS A -preScript (REALROM_EXTRA_PRESCRIPT, or -preScript on any headless run): the
// edits have to be in place before auto-analysis reads the listing. A prescript changes what
// analysis does, so realrom-test.sh refuses to bless with one set; use this for A/B experiments.
//
//   REALROM_EXTRA_PRESCRIPT="ApplyHints.java file:<path>" realrom-test.sh check nes --only rygar
//
// The path is one whitespace-free token (script args are space-separated). Without a file:
// argument the path comes from the GRM_HINTS environment variable.
//
// HINT FILE: one directive per line, whitespace-separated tokens; '#' starts a comment; blank
// lines are ignored. Directives are applied IN FILE ORDER, so put clear before context before
// disassemble. An address is anything the program's AddressFactory parses (a hex offset in the
// default space, or <space>::<hex> for an overlay such as W8000_B2::bfac); a RANGE is
// <start>..<end>, inclusive, or a single address.
//
//   clear       <range>                    clear code units (instructions and data)
//   context     <range> <register>=<value> set a register / context field (value: decimal or
//                                          0x hex) over the range, e.g. TMode-style bits
//   disassemble <addr>                     disassemble from addr (follows flow)
//   entry       <addr>                     add an external entry point and disassemble there
//   function    <addr> [name]              disassemble and create a function (named if given)
//   label       <addr> <name>              create a primary label
//
// FAILS LOUDLY, ALWAYS: an unreadable file, an unknown directive, a wrong token count, an address
// that does not parse or is not in memory, an unknown register, or an edit whose result cannot be
// confirmed (no instruction after disassemble, no function after function) throws with the file
// line, rather than letting analysis run against a state the hint file did not ask for.
//
// Prints one line per applied directive and a summary:
//
//   APPLYHINTS <line#> <directive> <detail>
//   APPLYHINTS done <n> directive(s) from <path>
//
//@category RetroMachines.Test

package setup;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;

public class ApplyHints extends GhidraScript {

	private String path;
	private int lineNo;

	@Override
	protected void run() throws Exception {
		if (currentProgram == null) {
			throw new IllegalStateException("ApplyHints: no program is open");
		}
		path = null;
		for (String arg : getScriptArgs()) {
			String[] kv = arg.split(":", 2);
			if (kv.length != 2 || !kv[0].equals("file") || kv[1].isEmpty()) {
				fail("malformed argument '" + arg + "'; expected file:<path> with no whitespace");
			}
			path = kv[1];
		}
		if (path == null) {
			path = System.getenv("GRM_HINTS");
		}
		if (path == null || path.isBlank()) {
			fail("no hint file: pass file:<path> or set GRM_HINTS");
		}
		List<String> lines;
		try {
			lines = Files.readAllLines(Path.of(path));
		}
		catch (Exception e) {
			fail("cannot read hint file: " + e);
			return; // unreachable
		}

		int applied = 0;
		for (int i = 0; i < lines.size(); i++) {
			lineNo = i + 1;
			String line = lines.get(i);
			int hash = line.indexOf('#');
			if (hash >= 0) {
				line = line.substring(0, hash);
			}
			line = line.strip();
			if (line.isEmpty()) {
				continue;
			}
			apply(line.split("\\s+"));
			applied++;
		}
		println("APPLYHINTS done " + applied + " directive(s) from " + path);
	}

	private void apply(String[] t) throws Exception {
		String directive = t[0];
		switch (directive) {
			case "clear" -> {
				arity(t, 2, 2);
				AddressSet range = range(t[1]);
				clearListing(range);
				report(directive, range.toString());
			}
			case "context" -> {
				arity(t, 3, 3);
				AddressSet range = range(t[1]);
				String[] rv = t[2].split("=", 2);
				if (rv.length != 2 || rv[0].isEmpty() || rv[1].isEmpty()) {
					fail("context needs <register>=<value>, got '" + t[2] + "'");
				}
				Register reg = currentProgram.getRegister(rv[0]);
				if (reg == null) {
					fail("unknown register '" + rv[0] + "' for " +
						currentProgram.getLanguageID());
				}
				BigInteger value = parseValue(rv[1]);
				Address start = range.getMinAddress();
				Address end = range.getMaxAddress();
				currentProgram.getProgramContext().setValue(reg, start, end, value);
				BigInteger back = currentProgram.getProgramContext().getValue(reg, start, false);
				if (!value.equals(back)) {
					fail("set " + reg.getName() + "=" + value + " at " + start + " but read back " +
						back);
				}
				report(directive, range + " " + reg.getName() + "=0x" + value.toString(16));
			}
			case "disassemble" -> {
				arity(t, 2, 2);
				Address a = address(t[1]);
				disassembleAt(a);
				report(directive, a.toString());
			}
			case "entry" -> {
				arity(t, 2, 2);
				Address a = address(t[1]);
				currentProgram.getSymbolTable().addExternalEntryPoint(a);
				disassembleAt(a);
				report(directive, a.toString());
			}
			case "function" -> {
				arity(t, 2, 3);
				Address a = address(t[1]);
				String name = t.length == 3 ? t[2] : null;
				disassembleAt(a);
				Function f = getFunctionAt(a);
				if (f == null) {
					f = createFunction(a, name);
				}
				else if (name != null) {
					f.setName(name, SourceType.USER_DEFINED);
				}
				if (f == null) {
					fail("could not create a function at " + a);
				}
				report(directive, a + " " + f.getName());
			}
			case "label" -> {
				arity(t, 3, 3);
				Address a = address(t[1]);
				createLabel(a, t[2], true, SourceType.USER_DEFINED);
				report(directive, a + " " + t[2]);
			}
			default -> fail("unknown directive '" + directive +
				"'; expected clear, context, disassemble, entry, function or label");
		}
	}

	/** Disassembles at a (unless already an instruction) and confirms an instruction is there. */
	private void disassembleAt(Address a) {
		if (getInstructionAt(a) == null) {
			disassemble(a);
		}
		Instruction instr = getInstructionAt(a);
		if (instr == null) {
			fail("no instruction at " + a + " after disassembling (conflicting data, or bytes " +
				"that do not decode? clear it first)");
		}
	}

	private AddressSet range(String token) {
		int dots = token.indexOf("..");
		Address start = address(dots < 0 ? token : token.substring(0, dots));
		Address end = dots < 0 ? start : address(token.substring(dots + 2));
		if (end.compareTo(start) < 0 || !start.getAddressSpace().equals(end.getAddressSpace())) {
			fail("bad range '" + token + "': end before start, or two different spaces");
		}
		return new AddressSet(start, end);
	}

	private Address address(String token) {
		Address a = currentProgram.getAddressFactory().getAddress(token);
		if (a == null) {
			fail("cannot parse address '" + token + "'");
		}
		if (!currentProgram.getMemory().contains(a)) {
			fail("address " + a + " is not in memory");
		}
		return a;
	}

	private BigInteger parseValue(String s) {
		try {
			return s.startsWith("0x") || s.startsWith("0X") ? new BigInteger(s.substring(2), 16)
					: new BigInteger(s);
		}
		catch (NumberFormatException e) {
			fail("bad value '" + s + "'; expected decimal or 0x hex");
			return null; // unreachable
		}
	}

	private void arity(String[] t, int min, int max) {
		if (t.length < min || t.length > max) {
			fail(t[0] + " takes " + (min - 1) + (max > min ? "-" + (max - 1) : "") +
				" argument(s), got " + (t.length - 1));
		}
	}

	private void report(String directive, String detail) {
		println("APPLYHINTS " + lineNo + " " + directive + " " + detail);
	}

	/** Reports loudly on both channels and throws, so headless never proceeds past a bad state. */
	private void fail(String message) {
		String where = lineNo > 0 ? path + ":" + lineNo + ": " : "";
		printerr("APPLYHINTS FAILED: " + where + message);
		throw new IllegalStateException("ApplyHints: " + where + message);
	}
}
