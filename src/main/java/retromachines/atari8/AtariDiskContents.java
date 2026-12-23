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
 * Everything {@link AtariDiskFileSystem} shows of one disk or tape image: its files, then what it
 * boots (beads grm-1.11.5 and grm-1.11.16). Pure logic, no Ghidra types.
 *
 * @param disk the sector layer, or null for a tape
 * @param tape the records, or null for a disk
 * @param members the files, the boot sectors last under {@link AtariBootSectors#MEMBER_NAME}
 * @param problems notes on what was left out
 */
record AtariDiskContents(AtrImage disk, AtariTape tape, List<Member> members, List<String> problems) {

	/**
	 * Reads a disk or tape image.
	 *
	 * @param bytes the whole file
	 * @param name its name. An image with no {@code .atr} or {@code .atx} header and no DOS files is only taken for a
	 *            boot disk when it is called {@code .xfd}: its size alone says too little.
	 * @return null when there is nothing to show
	 */
	static AtariDiskContents read(byte[] bytes, String name) {
		if (AtariTape.matches(bytes)) {
			return tape(AtariTape.of(bytes));
		}
		AtrImage disk = AtrImage.of(bytes);
		if (disk == null) {
			return null;
		}
		List<Member> members = new ArrayList<>();
		List<String> problems = new ArrayList<>(disk.problems());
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
				problems.add("no Atari DOS 2 files found; only what the disk boots is shown");
			}
		}
		return dos == null && boot == null ? null
				: new AtariDiskContents(disk, null, List.copyOf(members), List.copyOf(problems));
	}

	/** Tape files have no names. */
	private static AtariDiskContents tape(AtariTape tape) {
		List<Member> members = new ArrayList<>();
		for (byte[] file : tape.files()) {
			members.add(new Member(String.format(Locale.ROOT, "FILE%02d", members.size() + 1), false, 0,
				(file.length + AtariTape.RECORD - 1) / AtariTape.RECORD, file));
		}
		byte[] boot = tape.boot();
		if (boot != null) {
			members.add(new Member(AtariBootSectors.MEMBER_NAME, false, 1,
				boot.length / AtariTape.RECORD, boot));
		}
		return members.isEmpty() ? null
				: new AtariDiskContents(null, tape, List.copyOf(members), tape.problems());
	}

	/**
	 * Boots the image up to stage number {@code maxStages}, on a machine with the OS ROM {@code os}, or
	 * null; {@link #bootSectors} must not be null.
	 */
	AtariBootRun boot(int maxStages, AtariOsRom os) {
		return tape != null ? AtariBootRun.run(tape, bootSectors(), maxStages, os)
				: AtariBootRun.run(disk, bootSectors(), maxStages, os);
	}

	/** The sectors or records it boots from, or null when it is not bootable. */
	byte[] bootSectors() {
		Member last = members.isEmpty() ? null : members.get(members.size() - 1);
		return last == null || !last.name().equals(AtariBootSectors.MEMBER_NAME) ? null : last.data();
	}

	/**
	 * Adds what the boot loader reads next (bead grm-1.11.21), as {@link AtariBootRun#MEMBER_NAME}.
	 * Separate from {@link #read} because it runs the boot code, which a mere probe should not. A disk
	 * with DOS.SYS boots that file, so there is nothing to add.
	 */
	AtariDiskContents withLaterStage() {
		byte[] boot = bootSectors();
		if (boot == null || members.stream().anyMatch(m -> m.name().equals("DOS.SYS"))) {
			return this;
		}
		AtariBootRun run = boot(Integer.MAX_VALUE, null);
		List<String> notes = new ArrayList<>(problems);
		if (run.stage() == null) {
			notes.add("no later boot stage found: " + run.stop());
			return new AtariDiskContents(disk, tape, members, List.copyOf(notes));
		}
		byte[] file = AtariBootRun.toLoadFile(run.stage());
		List<Member> all = new ArrayList<>(members);
		all.add(new Member(AtariBootRun.MEMBER_NAME, false, 0, 0, file));
		notes.add(String.format(Locale.ROOT, "%s is the program at $%04X that the boot loader read, " +
			"found by running it", AtariBootRun.MEMBER_NAME, run.stage().entry()));
		return new AtariDiskContents(disk, tape, List.copyOf(all), List.copyOf(notes));
	}
}
