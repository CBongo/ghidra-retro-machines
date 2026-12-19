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

	private static final int[] STAGE_PROGRAM = { 0xA9, 0x40, 0x85, 0x3E, 0xA9, 0x05, 0x20, 0xD4, 0xBC,
		0x20, 0x11, 0xBD, 0x20, 0x1F, 0xBF, 0xA9, 0x60, 0x85, 0x3E, 0xA9, 0x06, 0x20, 0xD4, 0xBC,
		0x20, 0x1F, 0xBF, 0x4C, 0x03, 0x40 };

	private static void put(byte[] img, int track, int dos, int offset, int... bytes) {
		for (int i = 0; i < bytes.length; i++) {
			img[(track * 16 + dos) * 256 + offset + i] = (byte) bytes[i];
		}
	}

	/**
	 * A DOS-order disk whose stage (track 1 at $A000, track 2 at $B000, as the EA calls load them)
	 * has the three routines the hooks replace, the stage's page table and a small program that
	 * reads tracks 5 and 6 to $4000 and $6000 and jumps to {@code $4003}.
	 */
	private static byte[] stageDisk(int[] program, int delayFirstByte) {
		byte[] img = new byte[AppleDskImage.SIZE];
		Arrays.fill(img, (byte) 0xEA);
		put(img, 1, 7, 6, program);
		put(img, 2, 0, 0x1F, 0xA0, 0x0F, 0xB9, 0x64, 0xBF, 0x18, 0x65, 0x3E);
		int[] table = reverseDosTable();
		put(img, 2, 0, 0x64, table);
		put(img, 2, 3, 0xD4, 0x0A, 0x85, 0x4A, 0xAD, 0x0C, 0xBC);
		put(img, 2, 2, 0x11, delayFirstByte, 0x28, 0x38, 0x48, 0xE9, 0x01, 0xD0, 0xFC, 0x68, 0xE9,
			0x01, 0xD0, 0xF6, 0x60);
		put(img, 5, 15, 0, 0xEA, 0xEA, 0xEA, 0x4C, 0x03, 0x40);
		put(img, 6, 15, 0, 0xEA, 0xEA, 0xEA, 0xEA);
		return img;
	}

	private static List<AppleBootStages.Stage> boot2(byte[] img) {
		byte[] boot = boot0(EA_CALLS, reverseDosTable());
		return AppleBootStages.recoverBoot2(AppleDskImage.of(img, Order.DOS), boot,
			AppleBootStages.routinesSha256(boot));
	}

	@Test
	public void runningTheLoaderGivesThePagesTheStageReads() {
		List<AppleBootStages.Stage> stages = boot2(stageDisk(STAGE_PROGRAM, 0xA9));
		assertEquals(2, stages.size());
		assertEquals("BOOT2_4003#064000", stages.get(0).name());
		assertEquals(0x4003, stages.get(0).entry());
		assertEquals(0x1000, stages.get(0).data().length);
		assertEquals(0x4C, stages.get(0).data()[3]);
		assertEquals("BOOT2#066000", stages.get(1).name());
		assertEquals(-1, stages.get(1).entry());
		assertEquals(0xEA, stages.get(1).data()[0] & 0xFF);
		assertEquals(0xEA, stages.get(1).data()[0xFFF] & 0xFF);
		assertEquals(0x4003, AppleBootStages.entryOf(stages.get(0).name()));
		assertEquals(-1, AppleBootStages.entryOf(stages.get(1).name()));
	}

	@Test
	public void aHookSiteWithOtherBytesIsRefused() {
		assertTrue(boot2(stageDisk(STAGE_PROGRAM, 0xA8)).isEmpty());
	}

	@Test
	public void aRunThatHitsBrkIsRefused() {
		int[] program = STAGE_PROGRAM.clone();
		program[program.length - 1] = 0x03; // JMP $0303: zero bytes, BRK
		assertTrue(boot2(stageDisk(program, 0xA9)).isEmpty());
	}

	@Test
	public void unknownRoutinesGiveNoBoot2() {
		byte[] boot = boot0(EA_CALLS, reverseDosTable());
		assertTrue(AppleBootStages
				.recoverBoot2(AppleDskImage.of(stageDisk(STAGE_PROGRAM, 0xA9), Order.DOS), boot)
				.isEmpty());
	}
}
