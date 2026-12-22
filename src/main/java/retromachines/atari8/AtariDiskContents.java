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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import retromachines.atari8.AtariDosImage.Member;

/**
 * Everything {@link AtariDiskFileSystem} shows of one disk image: its DOS files, then its boot
 * sectors (bead grm-1.11.5). Pure logic, no Ghidra types.
 *
 * @param disk the sector layer
 * @param members the files, the boot sectors last under {@link AtariBootSectors#MEMBER_NAME}
 * @param problems notes on what was left out
 */
record AtariDiskContents(AtrImage disk, List<Member> members, List<String> problems) {

	/**
	 * Reads a disk image.
	 *
	 * @param bytes the whole file
	 * @param name its name. An image with no {@code .atr} header and no DOS files is only taken for a
	 *            boot disk when it is called {@code .xfd}: its size alone says too little.
	 * @return null when there is nothing to show
	 */
	static AtariDiskContents read(byte[] bytes, String name) {
		AtrImage disk = AtrImage.of(bytes);
		if (disk == null) {
			return null;
		}
		List<Member> members = new ArrayList<>();
		List<String> problems = new ArrayList<>();
		AtariDosImage dos = AtariDosImage.parse(bytes);
		if (dos != null) {
			members.addAll(dos.members());
			problems.addAll(dos.problems());
		}
		boolean isDisk = dos != null || AtrImage.hasHeader(bytes) ||
			(name != null && name.toLowerCase(Locale.ROOT).endsWith(".xfd"));
		byte[] boot = isDisk ? AtariBootSectors.recover(disk) : null;
		if (boot != null) {
			members.add(
				new Member(AtariBootSectors.MEMBER_NAME, false, 1, boot.length / 128, boot));
			if (dos == null) {
				problems.add("no Atari DOS 2 files found; only the boot sectors are shown");
			}
		}
		return dos == null && boot == null ? null
				: new AtariDiskContents(disk, List.copyOf(members), List.copyOf(problems));
	}
}
