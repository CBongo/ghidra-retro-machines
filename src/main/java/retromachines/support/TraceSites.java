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
package retromachines.support;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

import ghidra.program.model.address.Address;

/**
 * The sites an environment variable asks a diagnostic to trace: {@code all}, or hex offsets
 * separated by commas or spaces ({@code e01a,$b0d1,0x3d2b9}). Bead grm-2a2a.6.
 *
 * <p>An offset up to {@code $FFFF} matches that offset in every bank and every overlay; a larger
 * one matches only itself. An unset variable traces nothing. The convention these switches follow
 * is in docs/testing.md, "Trace switches".
 */
public final class TraceSites {

	private final boolean all;
	private final Set<Long> offsets;

	private TraceSites(boolean all, Set<Long> offsets) {
		this.all = all;
		this.offsets = offsets;
	}

	/**
	 * Reads the sites from an environment variable.
	 *
	 * @param variable the name of the environment variable
	 * @return the sites it names, or none when it is unset
	 */
	public static TraceSites fromEnv(String variable) {
		return parse(variable, System.getenv(variable));
	}

	static TraceSites parse(String variable, String spec) {
		Set<Long> offsets = new HashSet<>();
		if (spec == null || spec.isBlank()) {
			return new TraceSites(false, offsets);
		}
		if (spec.strip().toLowerCase(Locale.ROOT).equals("all")) {
			return new TraceSites(true, offsets);
		}
		for (String item : spec.strip().split("[,\\s]+")) {
			if (item.isEmpty()) {
				continue;
			}
			try {
				offsets.add(Long.parseUnsignedLong(item.replaceFirst("^(0[xX]|\\$)", ""), 16));
			}
			catch (NumberFormatException e) {
				// said out loud: a mistyped address otherwise reads as "nothing happened there"
				System.out.println(variable + ": not a hex address, ignored: " + item);
			}
		}
		return new TraceSites(false, offsets);
	}

	/** {@return whether any site is traced} */
	public boolean enabled() {
		return all || !offsets.isEmpty();
	}

	/** {@return whether every site is traced} */
	public boolean all() {
		return all;
	}

	/**
	 * Tests one address.
	 *
	 * @param address the address to test
	 * @return whether it is traced
	 */
	public boolean contains(Address address) {
		if (all) {
			return true;
		}
		if (offsets.isEmpty()) {
			return false;
		}
		long offset = address.getOffset();
		return offsets.contains(offset) || offsets.contains(offset & 0xffff);
	}

	/** {@return the listed offsets; empty when every site is traced, or none} */
	public Set<Long> offsets() {
		return Set.copyOf(offsets);
	}
}
