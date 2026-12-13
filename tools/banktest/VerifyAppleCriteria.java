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
// Criteria for the Apple DOS 3.3 file system fixtures (bead grm-1.10.5), a sibling family of
// VerifyCbmCriteria; see VerifyBase for the arrangement. Fixture contract from mkdos33test.py:
// one B member loaded from a .dsk or .po by Dos33FileSystem and imported with the stock
// BinaryLoader, so the program is the member's bytes (header stripped) at address 0.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.MemoryBlock;

public class VerifyAppleCriteria extends VerifyBase {

	VerifyAppleCriteria(GhidraScript script, Verdict verdict) {
		super(script, verdict);
	}

	/** The member is NAME#062000 (B, load address $2000) and holds the 300 payload bytes. */
	protected void checkDos33Member(String expectedName) {
		MemoryBlock b = currentProgram.getMemory().getBlock(addr(0));
		String head = bytesAt(null, 0, 8);
		String tail = bytesAt(null, 299, 1);
		long size = b == null ? -1 : b.getSize();

		println("=== BANKDUMP BEGIN ===");
		println("BLOCK " + describeBlock(b) + " BYTES " + head);
		println("TAIL " + tail);
		println("=== BANKDUMP END ===");

		criterion("dos33-member-name", expectedName.equals(currentProgram.getName()),
			currentProgram.getName());
		criterion("dos33-head-bytes", "44 33 33 46 00 01 02 03".equals(head), head);
		criterion("dos33-payload-length", b != null && b.isInitialized() && size == 300,
			describeBlock(b));
		criterion("dos33-last-byte", "00".equals(tail), tail);
	}
}
