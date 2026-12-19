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
package retromachines.apple2;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.List;

import org.junit.Test;

import retromachines.apple2.AppleDskImage.Order;

/**
 * The stage after {@code BOOT0} (grm-1.10.41). The real loader's routines are not ours to
 * commit, so the parse runs against a synthetic {@code BOOT0} whose routines hash the test
 * computes; the real-ROM row {@code apple2_archon_boot1} covers the shipped hash.
 */
public class AppleBootStagesTest {

	private static final int[] PO = { 0, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 15 };

	/** The EA call list: track 2 to $B000, track 1 to $A000, return to $A806. */
	private static final int[] EA_CALLS = { 0xA9, 0xB0, 0x85, 0x3E, 0xA9, 0x02, 0x20, 0x00, 0x0C,
		0xA9, 0xA0, 0x85, 0x3E, 0xA9, 0xA8, 0x48, 0xA9, 0x01, 0x20, 0x00, 0x0C, 0xA9, 0x05, 0x48,
		0xA9, 0x00, 0x20, 0xC8, 0x09, 0x4C, 0x05, 0x0A };

	/** Five sectors at $0800: JMP $0804, {@code calls}, filler routines, page table at $0C48. */
	private static byte[] boot0(int[] calls, int[] pageTable) {
		byte[] b = new byte[5 * 256];
		Arrays.fill(b, (byte) 0xEA);
		b[0] = 5;
		b[1] = 0x4C;
		b[2] = 0x04;
		b[3] = 0x08;
		for (int i = 0; i < calls.length; i++) {
			b[4 + i] = (byte) calls[i];
		}
		for (int p = 0; p < 16; p++) {
			b[0x448 + p] = (byte) pageTable[p];
		}
		return b;
	}

	/** {@code T[p] = 15 - dos(p)}, as on the EA disks. */
	private static int[] reverseDosTable() {
		int[] t = new int[16];
		for (int p = 0; p < 16; p++) {
			t[p] = 15 - AppleBootImage.dosSectorOf(p);
		}
		return t;
	}

	/** Every DOS sector d of track t filled with {@code t << 4 | d}, stored in {@code order}. */
	private static AppleDskImage disk(Order order) {
		byte[] img = new byte[AppleDskImage.SIZE];
		for (int t = 0; t < AppleDskImage.TRACKS; t++) {
			for (int d = 0; d < 16; d++) {
				int fileSector = order == Order.DOS ? d : PO[d];
				Arrays.fill(img, (t * 16 + fileSector) * 256, (t * 16 + fileSector + 1) * 256,
					(byte) (t << 4 | d));
			}
		}
		return AppleDskImage.of(img, order);
	}

	@Test
	public void eaCallListLoadsTracksOneAndTwoBackwards() {
		byte[] boot = boot0(EA_CALLS, reverseDosTable());
		for (Order order : Order.values()) {
			List<AppleBootStages.Stage> stages = AppleBootStages.recover(disk(order), boot,
				AppleBootStages.routinesSha256(boot));
			assertEquals(order.name(), 1, stages.size());
			AppleBootStages.Stage s = stages.get(0);
			assertEquals("BOOT1_A806#06A000", s.name());
			assertEquals(0xA000, s.loadAddress());
			assertEquals(0xA806, s.entry());
			assertEquals(0x2000, s.data().length);
			// page $A0 + 15 - d holds track 1 DOS sector d; $B0 + 15 - d track 2's.
			assertEquals(0x1F, s.data()[0x0000]);
			assertEquals(0x10, s.data()[0x0F00]);
			assertEquals(0x2F, s.data()[0x1000]);
			assertEquals(0x20, s.data()[0x1FFF]);
		}
	}

	@Test
	public void unknownRoutinesGiveNoStage() {
		byte[] boot = boot0(EA_CALLS, reverseDosTable());
		assertTrue(AppleBootStages.recover(disk(Order.DOS), boot).isEmpty());
		assertTrue(AppleBootStages.recover(disk(Order.DOS), Arrays.copyOf(boot, 256),
			AppleBootStages.routinesSha256(boot)).isEmpty());
	}

	@Test
	public void separateRunsAreSeparateMembersAndOnlyOneIsEntered() {
		int[] calls = { 0xA9, 0x40, 0x85, 0x3E, 0xA9, 0x03, 0x20, 0x00, 0x0C, 0xA9, 0x90, 0x85,
			0x3E, 0xA9, 0x90, 0x48, 0xA9, 0x04, 0x20, 0x00, 0x0C, 0xA9, 0xFF, 0x48, 0x4C, 0x05,
			0x0A };
		byte[] boot = boot0(calls, reverseDosTable());
		List<AppleBootStages.Stage> stages = AppleBootStages.recover(disk(Order.DOS), boot,
			AppleBootStages.routinesSha256(boot));
		assertEquals(2, stages.size());
		assertEquals("BOOT1#064000", stages.get(0).name());
		assertEquals(-1, stages.get(0).entry());
		assertEquals("BOOT1_9100#069000", stages.get(1).name());
		assertEquals(0x9100, stages.get(1).entry());
	}

	@Test
	public void namesGiveTheEntry() {
		assertEquals(0x0801, AppleBootStages.entryOf(AppleBootImage.MEMBER_NAME));
		assertEquals(0xA806, AppleBootStages.entryOf("disk.dsk/BOOT1_A806#06A000"));
		assertEquals(-1, AppleBootStages.entryOf("BOOT1#064000"));
		assertEquals(-1, AppleBootStages.entryOf("HELLO#06A000"));
		assertTrue(AppleBootStages.isStageMember("BOOT1#064000"));
		assertTrue(AppleBootStages.isStageMember("a\\BOOT1_A806#06A000"));
		assertFalse(AppleBootStages.isStageMember("BOOT1_A806#04A000"));
		assertFalse(AppleBootStages.isStageMember(null));
	}

	@Test
	public void bootEntryStaysInsideTheData() {
		assertEquals(0xA806, AppleProgramLoader.bootEntry("BOOT1_A806#06A000", 0xA000, 0x2000));
		assertEquals(0xA000, AppleProgramLoader.bootEntry("BOOT1_C806#06A000", 0xA000, 0x2000));
		assertEquals(0x0801, AppleProgramLoader.bootEntry(AppleBootImage.MEMBER_NAME, 0x800, 256));
	}
}
