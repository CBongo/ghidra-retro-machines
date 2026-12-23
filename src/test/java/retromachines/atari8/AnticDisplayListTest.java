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
package retromachines.atari8;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.util.HexFormat;
import java.util.List;
import java.util.function.IntUnaryOperator;

import org.junit.Test;

/** {@link AnticDisplayList} (bead grm-1.11.12): what is a display list and what its bytes say. */
public class AnticDisplayListTest {

	private static List<AnticDisplayList.Instruction> decode(int at, String hex) {
		byte[] bytes = HexFormat.of().parseHex(hex.replace(" ", ""));
		IntUnaryOperator read = a -> a >= at && a < at + bytes.length ? bytes[a - at] & 0xFF : -1;
		return AnticDisplayList.decode(at, read);
	}

	private static String text(List<AnticDisplayList.Instruction> list) {
		return String.join("; ", list.stream().map(i -> i.describe()).toList());
	}

	@Test
	public void theOsTextScreen() {
		String screen = "70 70 70 42 40 9c" + " 02".repeat(23) + " 41 20 9c";
		var list = decode(0x9C20, screen);
		assertEquals(3 + 1 + 23 + 1, list.size());
		assertEquals(0x9C40, list.get(3).operand());
		assertEquals("wait for vertical blank, then jump", list.get(27).describe());
		assertEquals(24 + 24 * 8,
			list.stream().filter(i -> !i.isEnd()).mapToInt(i -> i.scanLines()).sum());
	}

	@Test
	public void eachBitIsNamed() {
		assertEquals("1 blank line, interrupt; " +
			"mode 7: 20-column text, 16 lines high, horizontal scroll, vertical scroll, " +
			"screen memory at $4000, interrupt; mode F: 320 x 2 colors; " +
			"wait for vertical blank, then jump", text(decode(0x2000, "80 f7 00 40 0f 41 00 20")));
	}

	@Test
	public void aJumpIsFollowed() {
		var list = decode(0x2000, "02 01 06 20 ff ff 0d 41 00 20");
		assertEquals("[8192, 8193, 8198, 8199]",
			list.stream().map(i -> i.address()).toList().toString());
	}

	@Test
	public void otherBytesAreNotAList() {
		assertNull("never ends", decode(0x2000, "00".repeat(300)));
		assertNull("shows nothing", decode(0x2000, "70 70 70 41 00 20"));
		assertNull("a loop with no wait", decode(0x2000, "02 01 00 20"));
		assertNull("too tall", decode(0x2000, "07".repeat(17) + "41 00 20"));
		assertNull("runs off the end", decode(0x2000, "02 02 02"));
		assertNull("operand cut off", decode(0x2000, "02 41 00"));
	}

	@Test
	public void screenLinesFollowOneAnother() {
		var lines = AnticDisplayList.screenLines(
			decode(0x2000, "70 02 42 00 40 12 06 4f f0 4f 0f 41 00 20"));
		assertEquals("[Line[mode=2, address=16384, length=40], Line[mode=2, address=16424, length=48]," +
			" Line[mode=6, address=16472, length=20], Line[mode=15, address=20464, length=40]," +
			" Line[mode=15, address=16408, length=40]]", lines.toString());
	}

	@Test
	public void theListCounterWrapsAtOneK() {
		// the byte after $23FF is $2000, which is not there
		assertNull(decode(0x23FE, "02 02 41 fe 23"));
	}
}
