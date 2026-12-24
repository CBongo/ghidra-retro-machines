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
// Lists every Error bookmark with where it is and, for a "flow from X" disassembly error, the
// instruction that flowed there (bead grm-9nxj.81, the w_kss "Disassembly not permitted within
// mapped memory block" bookmarks). One line per bookmark:
//   ERRBM <addr> block=<block> cat=<category> | <comment>
//     from <addr> <instruction> fn=<function> tags=<function tags> block=<block>
//     chain <addr> <mnemonic> <- ...
// The "from" line is printed when the comment names a flow source. A "chain" line follows the flow back
// from that source, and from the instruction that is in the way when the comment names one: by the
// fall-through, else (marked *) by the first flow reference. Errors whose chains join at one instruction
// have one cause (grm-1.12.27: a CASE whose table was read too long). Ends with `ERRBM total <n>`.
// Run as REALROM_EXTRA_POSTSCRIPT or as a snes-rom-sweep.sh --script. Read-only.

package probe;

import java.util.HashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionTag;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class ErrorBookmarkProbe extends GhidraScript {

	private static final Pattern FROM = Pattern.compile("flow from ([\\w:]+)");
	private static final Pattern CONFLICT =
		Pattern.compile("conflicting instruction at ([\\w:]+)");
	private static final int CHAIN = 24;

	@Override
	protected void run() throws Exception {
		int n = 0;
		var it = currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR);
		while (it.hasNext()) {
			Bookmark b = it.next();
			n++;
			println(String.format("ERRBM %s block=%s cat=%s | %s", b.getAddress(),
				block(b.getAddress()), b.getCategory(), b.getComment()));
			Matcher m = FROM.matcher(b.getComment());
			boolean flow = m.find();
			Matcher c = CONFLICT.matcher(b.getComment());
			if (c.find()) {
				chain(c.group(1));
			}
			if (!flow) {
				continue;
			}
			Address from = currentProgram.getAddressFactory().getAddress(m.group(1));
			Instruction in = from == null ? null : getInstructionAt(from);
			Function f = from == null ? null : getFunctionContaining(from);
			StringBuilder tags = new StringBuilder();
			if (f != null) {
				for (FunctionTag t : f.getTags()) {
					tags.append(tags.length() == 0 ? "" : ",").append(t.getName());
				}
			}
			println(String.format("ERRBM   from %s %s fn=%s tags=%s block=%s", from,
				in == null ? "-" : in.toString(), f == null ? "-" : f.getName() + "@" +
					f.getEntryPoint(), tags.length() == 0 ? "-" : tags, block(from)));
			chain(m.group(1));
		}
		println("ERRBM total " + n);
	}

	private void chain(String start) {
		Address a = currentProgram.getAddressFactory().getAddress(start);
		StringBuilder s = new StringBuilder("ERRBM   chain");
		Set<Address> seen = new HashSet<>();
		for (int i = 0; i < CHAIN && a != null && seen.add(a); i++) {
			Instruction in = getInstructionContaining(a);
			if (in == null) {
				s.append(" <- ").append(a).append(" -");
				break;
			}
			s.append(i == 0 ? " " : " <- ").append(in.getMinAddress()).append(' ')
					.append(in.getMnemonicString());
			a = in.getFallFrom();
			if (a == null) {
				for (Reference r : getReferencesTo(in.getMinAddress())) {
					if (r.getReferenceType().isFlow()) {
						a = r.getFromAddress();
						s.append('*');
						break;
					}
				}
			}
		}
		println(s.toString());
	}

	private String block(Address a) {
		MemoryBlock b = a == null ? null : currentProgram.getMemory().getBlock(a);
		return b == null ? "-" : b.getName();
	}
}
