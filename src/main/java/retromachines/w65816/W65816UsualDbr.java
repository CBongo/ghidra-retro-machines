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
package retromachines.w65816;

import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;

/**
 * The data bank a program normally runs with (grm-gipk.15, grm-gipk.17): the one that most of the
 * instructions with a tracked DBR have. Equinox has $00 at 95% of them, Faceball 2000 $03 at 73%.
 * <p>
 * It is a guess for a routine whose DBR is not known, for instance because only an unresolved
 * dispatch reaches it. Use it only where something else can refute it, such as the entries of a
 * table; it is never stamped as a register value.
 */
public final class W65816UsualDbr {

	/** Fewer instructions with a known DBR than this say nothing. */
	static final int MIN_KNOWN = 256;

	private W65816UsualDbr() {
	}

	/** The usual DBR (0-255), or {@link W65816TrackedDbr#UNKNOWN} when no ROM bank stands out. */
	public static int of(Program program) {
		int[] count = new int[256];
		int known = 0;
		for (Instruction in : program.getListing().getInstructions(true)) {
			int dbr = W65816TrackedDbr.at(program, in.getMinAddress());
			if (dbr != W65816TrackedDbr.UNKNOWN) {
				count[dbr]++;
				known++;
			}
		}
		int best = 0;
		for (int b = 1; b < count.length; b++) {
			if (count[b] > count[best]) {
				best = b;
			}
		}
		boolean stands = known >= MIN_KNOWN && 3L * count[best] >= 2L * known;
		return stands && best != 0x7e && best != 0x7f ? best : W65816TrackedDbr.UNKNOWN;
	}
}
