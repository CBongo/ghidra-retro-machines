package retromachines.apple2;

import static org.junit.Assert.*;

import java.util.List;

import org.junit.Test;

/** The DOS 3.3 boot's own stage (grm-1.10.45), on a synthetic disk. */
public class AppleBootDos33StageTest {

	private static final int[] TABLE = { 0, 13, 11, 9, 7, 5, 3, 1, 14, 12 };

	/** Every sector of track 0 is filled with its physical number plus $40. */
	private static byte[] disk() {
		byte[] raw = new byte[AppleDskImage.SIZE];
		for (int p = 1; p < AppleDskImage.SECTORS_PER_TRACK; p++) {
			int at = AppleBootImage.dosSectorOf(p) * AppleDskImage.SECTOR_SIZE;
			for (int i = 0; i < AppleDskImage.SECTOR_SIZE; i++) {
				raw[at + i] = (byte) (0x40 + p);
			}
		}
		raw[0] = 1;
		raw[1] = (byte) 0xEA;
		int[] exit = { 0xEE, 0xFE, 0x08, 0xEE, 0xFE, 0x08 };
		for (int i = 0; i < exit.length; i++) {
			raw[0x39 + i] = (byte) exit[i];
		}
		raw[0x4A] = 0x6C;
		raw[0x4B] = (byte) 0xFD;
		raw[0x4C] = 0x08;
		for (int x = 0; x < TABLE.length; x++) {
			raw[0x4D + x] = (byte) TABLE[x];
		}
		raw[0xFE] = (byte) 0xB6;
		raw[0xFF] = 9;
		return raw;
	}

	private static List<AppleBootStages.Stage> recover(byte[] raw, String stockSha256) {
		AppleDskImage image = AppleDskImage.of(raw, AppleDskImage.Order.DOS);
		byte[] boot = AppleBootImage.recover(image);
		return AppleBootStages.recoverDos33(image, boot, AppleBootStages.sha256(boot, 1, 0x38),
			java.util.Set.of(stockSha256));
	}

	@Test
	public void modifiedStageIsShownInLoadOrder() {
		List<AppleBootStages.Stage> out = recover(disk(), "");
		assertEquals(1, out.size());
		AppleBootStages.Stage s = out.get(0);
		assertEquals("BOOT1_B700#06B600", s.name());
		assertEquals(0xB600, s.loadAddress());
		assertEquals(0xB700, AppleBootStages.entryOf("#" + s.name()));
		assertEquals(10 * 256, s.data().length);
		for (int x = 1; x < TABLE.length; x++) {
			assertEquals((byte) (0x40 + TABLE[x]), s.data()[x * 256]);
		}
	}

	@Test
	public void stockStageIsHidden() {
		byte[] data = recover(disk(), "").get(0).data();
		assertTrue(
			recover(disk(), AppleBootStages.dos33CodeSha256(data)).isEmpty());
	}

	@Test
	public void anotherExitGivesNoEntry() {
		byte[] raw = disk();
		raw[0x4A] = 0x4C;
		assertEquals("BOOT1#06B600", recover(raw, "").get(0).name());
	}

	@Test
	public void otherShapesShowNothing() {
		AppleDskImage image = AppleDskImage.of(disk(), AppleDskImage.Order.DOS);
		assertTrue(
			AppleBootStages.recoverDos33(image, AppleBootImage.recover(image)).isEmpty());
		byte[] raw = disk();
		raw[0xFF] = 16;
		assertTrue(recover(raw, "").isEmpty());
		raw = disk();
		raw[0xFE] = (byte) 0xBF;
		assertTrue(recover(raw, "").isEmpty());
		raw = disk();
		raw[0x4E] = 16;
		assertTrue(recover(raw, "").isEmpty());
	}
}
