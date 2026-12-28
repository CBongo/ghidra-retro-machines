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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Set;

import org.junit.Test;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;

/** {@link TraceSites}: how a trace switch names its sites. */
public class TraceSitesTest {

	private static final AddressSpace RAM =
		new GenericAddressSpace("ram", 24, AddressSpace.TYPE_RAM, 0);

	private static Address at(long offset) {
		return RAM.getAddress(offset);
	}

	@Test
	public void unsetOrBlankTracesNothing() {
		for (String spec : new String[] { null, "", "  " }) {
			TraceSites t = TraceSites.parse("GRM_X", spec);
			assertFalse(t.enabled());
			assertFalse(t.contains(at(0)));
		}
	}

	@Test
	public void allTracesEverySite() {
		TraceSites t = TraceSites.parse("GRM_X", " ALL ");
		assertTrue(t.enabled());
		assertTrue(t.all());
		assertTrue(t.contains(at(0x123456)));
	}

	@Test
	public void aShortOffsetMatchesInEveryBankAndALongOneOnlyItself() {
		TraceSites t = TraceSites.parse("GRM_X", "$e01a, 0x03d2b9 b0d1");
		assertEquals(Set.of(0xe01aL, 0x3d2b9L, 0xb0d1L), t.offsets());
		assertTrue(t.contains(at(0xe01a)));
		assertTrue(t.contains(at(0x15e01a)));
		assertTrue(t.contains(at(0x3d2b9)));
		assertFalse(t.contains(at(0xd2b9)));
		assertFalse(t.contains(at(0x4d2b9)));
	}

	@Test
	public void aMistypedItemIsLeftOutAndTheOthersKept() {
		TraceSites t = TraceSites.parse("GRM_X", "e01a,wxyz");
		assertEquals(Set.of(0xe01aL), t.offsets());
	}
}
