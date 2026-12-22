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
package retromachines.cbm;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.Test;

import retromachines.cbm.Cbm1541Dos.Delivery;
import retromachines.cbm.Cbm1541Dos.DeliveryKind;

/** {@link Cbm1541Dos} over disk images built in the test (bead grm-5c93.3). */
public class Cbm1541DosTest {

	private static final byte[] ALPHA = { 0x01, 0x08, 1, 2, 3 };
	private static final byte[] BETA = { 0x00, (byte) 0xC0, 9, 8 };

	private final D64ImageTest.Builder disk = new D64ImageTest.Builder(D64Image.SIZE_35_ERRORS)
			.file(0x82, pet("ALPHA"), ALPHA)
			.file(0x82, pet("BETA"), BETA)
			.file(0x83, pet("&UTIL"),
				new byte[] { 0x00, 0x05, 2, 0x11, 0x22, 0x38, 0x10, 0x06, 1, 0x33, 0x4A });
	private Cbm1541Dos dos;

	private static byte[] pet(String s) {
		return s.getBytes(StandardCharsets.US_ASCII);
	}

	private Cbm1541Dos dos() {
		if (dos == null) {
			dos = new Cbm1541Dos(D64Image.parse(disk.img));
		}
		return dos;
	}

	private void send(int secondary, byte[] bytes) {
		dos().listen(secondary);
		for (byte b : bytes) {
			dos().write(b & 0xFF);
		}
		dos().unlisten();
	}

	private void open(int channel, String name) {
		send(0xF0 | channel, pet(name));
	}

	private void command(String text, int... tail) {
		byte[] b = Arrays.copyOf(pet(text), text.length() + tail.length);
		for (int i = 0; i < tail.length; i++) {
			b[text.length() + i] = (byte) tail[i];
		}
		send(0x6F, b);
	}

	/** Reads until EOI, or until the drive has nothing. */
	private byte[] receive(int channel) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		dos().talk(0x60 | channel);
		for (int i = 0; i < 0x10000; i++) {
			int v = dos().read();
			if (v < 0) {
				break;
			}
			out.write(v);
			if (dos().isLastByte()) {
				break;
			}
		}
		dos().untalk();
		return out.toByteArray();
	}

	private String status() {
		return new String(receive(15), StandardCharsets.US_ASCII);
	}

	private void fillSector(int track, int sector) {
		int off = D64ImageTest.Builder.off(track, sector);
		for (int i = 0; i < 256; i++) {
			disk.img[off + i] = (byte) (i ^ 0x5A);
		}
	}

	private Delivery onlyDelivery() {
		assertEquals(1, dos().deliveries().size());
		return dos().deliveries().get(0);
	}

	@Test
	public void powerOnStatusThenOk() {
		assertEquals("73,CBM DOS V2.6 1541,00,00\r", status());
		assertEquals("00, OK,00,00\r", status());
	}

	@Test
	public void opensByNameAndWildcard() {
		open(0, "BETA");
		assertArrayEquals(BETA, receive(0));
		open(2, "0:AL?HA,P,R");
		assertArrayEquals(ALPHA, receive(2));
		open(2, "B*");
		assertArrayEquals(BETA, receive(2));
		open(2, "ALPH");
		assertEquals(0, receive(2).length);
		assertEquals("62,FILE NOT FOUND,00,00\r", status());
	}

	@Test
	public void starIsTheFirstFileThenTheLastProgram() {
		open(0, "*");
		assertArrayEquals(ALPHA, receive(0));
		open(0, "BETA");
		open(0, "*");
		assertArrayEquals(BETA, receive(0));
		command("UJ");
		open(0, "*");
		assertArrayEquals(ALPHA, receive(0));
	}

	@Test
	public void directoryListingNamesTheFiles() {
		open(0, "$");
		String text = new String(receive(0), StandardCharsets.ISO_8859_1);
		assertTrue(text, text.contains("\"ALPHA\" PRG") && text.contains("\"&UTIL\" USR"));
	}

	@Test
	public void bufferGoesToTheHighestFree() {
		open(2, "#");
		assertEquals(3, dos().ram()[0x600]);
		open(3, "#");
		assertEquals(2, dos().ram()[0x500]);
		open(4, "#3");
		assertEquals("70,NO CHANNEL,00,00\r", status());
		send(0xE2, new byte[0]);
		open(4, "#3");
		assertEquals("00, OK,00,00\r", status());
	}

	@Test
	public void u1ReadsAWholeSector() {
		fillSector(20, 5);
		open(2, "#");
		command("U1:2 0 20 5");
		assertEquals("00, OK,00,00\r", status());
		byte[] got = receive(2);
		assertEquals(256, got.length);
		assertEquals(0x5A, got[0]);
		assertEquals((byte) (0xFF ^ 0x5A), got[255]);
		command("B-P 2,16");
		assertEquals(0x10 ^ 0x5A, receive(2)[0]);
		command("UA:2,0,20,99");
		assertEquals("66,ILLEGAL TRACK OR SECTOR,20,99\r", status());
	}

	@Test
	public void blockReadStopsAtTheCountByte() {
		int off = D64ImageTest.Builder.off(20, 5);
		byte[] sector = { 3, 'X', 'Y', 'Z', 'Q' };
		System.arraycopy(sector, 0, disk.img, off, sector.length);
		open(2, "#");
		command("B-R:2 0 20 5");
		assertArrayEquals(pet("XYZ"), receive(2));
	}

	@Test
	public void sectorErrorsComeFromTheErrorTable() {
		disk.img[D64Image.SIZE_35 + D64Image.sectorIndexForTest(35, 13)] = 5;
		open(2, "#");
		command("U1:2 0 35 13");
		assertEquals("23,READ ERROR,35,13\r", status());
	}

	@Test
	public void memoryWriteReadAndExecute() {
		command("M-W", 0x00, 0x03, 3, 0x0D, 0xA9, 0x0D);
		command("M-R", 0x00, 0x03, 3);
		assertArrayEquals(new byte[] { 0x0D, (byte) 0xA9, 0x0D }, receive(15));
		assertTrue(dos().ramWritten()[0x302]);
		assertEquals(0, dos().deliveries().size());
		command("M-E", 0x00, 0x03);
		assertEquals(DeliveryKind.MEMORY_EXECUTE, onlyDelivery().kind());
		assertEquals(0x300, onlyDelivery().entry());
		assertNull(dos().unmodelled());
	}

	/** EA's loader steps the head itself, rereads a sector and checks the stepper bits. */
	@Test
	public void theHeadPortReadsBackWhatAProgramWrote() {
		assertFalse(dos().headMoved());
		command("M-W", 0x00, 0x1C, 1, 0x9E);
		assertTrue(dos().headMoved());
		command("M-R", 0x00, 0x1C);
		assertEquals(2, receive(15)[0] & 3);
		assertNull(dos().unmodelled());
		dos = null;
		command("M-R", 0x00, 0x1C);
		assertNotNull("nothing was written, so the value is not known", dos().unmodelled());
	}

	@Test
	public void memoryWriteIntoTheJobQueueStartsAJob() {
		command("M-W", 0x06, 0x00, 2, 18, 0);
		assertEquals(0, dos().deliveries().size());
		command("M-W", 0x00, 0x00, 1, 0x80);
		assertEquals(DeliveryKind.JOB_QUEUE, onlyDelivery().kind());
	}

	@Test
	public void blockExecuteLoadsTheSectorAndRunsTheBuffer() {
		fillSector(20, 5);
		open(2, "#0");
		command("B-E:2 0 20 5");
		assertEquals(DeliveryKind.BLOCK_EXECUTE, onlyDelivery().kind());
		assertEquals(0x300, onlyDelivery().entry());
		assertEquals("B-E:2 0 20 5", onlyDelivery().command());
		assertEquals(0x5A, onlyDelivery().code()[0]);
		assertEquals(0x5A, dos().ram()[0x300]);
	}

	@Test
	public void userVectors() {
		command("U3");
		command("UH");
		assertEquals(0x500, dos().deliveries().get(0).entry());
		assertEquals(0x50F, dos().deliveries().get(1).entry());
		command("UI-");
		assertEquals(2, dos().deliveries().size());
		assertNull(dos().unmodelled());
	}

	@Test
	public void utilityFileIsLoadedAndRunAtItsFirstBlock() {
		command("&UTIL");
		assertEquals(DeliveryKind.UTILITY_FILE, onlyDelivery().kind());
		assertEquals(0x500, onlyDelivery().entry());
		assertEquals(0x22, dos().ram()[0x501]);
		assertEquals(0x33, dos().ram()[0x610]);
	}

	@Test
	public void whatIsNotModelledIsNamed() {
		command("M-R", 0xFE, 0xFF, 2);
		assertNotNull(dos().unmodelled());
		dos = null;
		command("S0:ALPHA");
		assertTrue(dos().unmodelled(), dos().unmodelled().contains("S0:ALPHA"));
	}

	@Test
	public void badCommandsSetTheStatus() {
		command("HELLO");
		assertEquals("31,SYNTAX ERROR,00,00\r", status());
		send(0x6F, new byte[42]);
		assertEquals("32,SYNTAX ERROR,00,00\r", status());
	}
}
