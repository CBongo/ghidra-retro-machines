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
package retromachines.ti99;

import java.util.Arrays;

/**
 * One file of a program that Editor/Assembler option 5 runs (bead grm-1.12.8). Pure logic.
 * <p>
 * Three words come first: whether another file follows, the length, and the load address. Programs of
 * more than 8K are split over files whose names count up in the last letter; the first file's load
 * address is where the program starts. In 1250 such files on real disks the length counted those three
 * words in about 870 and left them out in about 340, so it is only an upper limit.
 *
 * @param more whether another file follows
 * @param load the load address
 * @param data the bytes that go there
 */
@SuppressWarnings("ArrayRecordComponent") // never compared; the file's own bytes
record TiMemoryImage(boolean more, int load, byte[] data) {

	static final int HEADER = 6;

	/** Null when {@code file} does not have the three words of such a file. */
	static TiMemoryImage parse(byte[] file) {
		if (file.length <= HEADER) {
			return null;
		}
		int flag = TiFile.word(file, 0);
		int length = TiFile.word(file, 2);
		int load = TiFile.word(file, 4);
		// Up to a sector more than there is, for a file that was not padded.
		if ((flag != 0 && flag != 0xFFFF) || length == 0 || length > file.length + TiFile.SECTOR) {
			return null;
		}
		int size = Math.min(length, file.length - HEADER);
		return load + size > 0x10000 ? null
				: new TiMemoryImage(flag != 0, load, Arrays.copyOfRange(file, HEADER, HEADER + size));
	}
}
