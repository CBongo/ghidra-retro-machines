package retromachines.cbm;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Boots many C64 disk images with {@link C64BootRun}, several at a time, and prints for each the
 * stages, the drive deliveries, why the run stopped and the CPU state. Written for bead
 * grm-5c93.11 (why disks stop at a serial line write); run it by {@code boot_survey.sh}, which
 * compiles it into the extension's package.
 * <p>
 * Arguments: {@code <max steps> <RAM dump directory or -> <image or directory>...}. The ROMs come
 * from GRM_C64_KERNAL and GRM_C64_BASIC. A dump is the 64K of RAM, for {@code dis_bin.py ram}.
 */
public final class BootRunSurvey {

	private BootRunSurvey() {
	}

	public static void main(String[] args) throws Exception {
		long steps = Long.parseLong(args[0]);
		Path dumps = args[1].equals("-") ? null : Path.of(args[1]);
		byte[] kernal = Files.readAllBytes(Path.of(System.getenv("GRM_C64_KERNAL")));
		byte[] basic = Files.readAllBytes(Path.of(System.getenv("GRM_C64_BASIC")));
		List<File> images = Arrays.stream(args).skip(2).map(File::new)
				.flatMap(f -> f.isDirectory() ? Arrays.stream(f.listFiles()) : java.util.stream.Stream.of(f))
				.filter(f -> f.getName().toLowerCase(Locale.ROOT).matches(".*\\.[dg]64"))
				.sorted().toList();
		images.parallelStream().map(f -> survey(f, kernal, basic, steps, dumps))
				.forEachOrdered(System.out::print);
	}

	private static String survey(File f, byte[] kernal, byte[] basic, long steps, Path dumps) {
		StringBuilder sb = new StringBuilder("== " + f.getName() + "\n");
		try {
			D64Image disk = D64Image.parse(D64Image.asD64Bytes(Files.readAllBytes(f.toPath())));
			if (disk == null) {
				return sb.append("  unreadable\n").toString();
			}
			C64BootRun m = new C64BootRun(disk, kernal, basic);
			C64BootRun.Result r = m.run(Integer.MAX_VALUE, steps);
			for (C64BootRun.Stage s : r.stages()) {
				sb.append("  ").append(s.description());
				if (s.entry() >= 0) {
					sb.append(String.format(" entry %04X", s.entry()));
				}
				for (int[] g : s.ranges()) {
					sb.append(String.format(" %04X-%04X", g[0], g[1]));
				}
				sb.append('\n');
			}
			sb.append(String.format("  deliveries %d, port %02X/%02X, DD00 %02X DD02 %02X D01A %02X%n",
				m.dos().deliveries().size(), m.portDdr(), m.portData(), m.ioRegister(0xDD00),
				m.ioRegister(0xDD02), m.ioRegister(0xD01A)));
			sb.append(String.format("  A=%02X X=%02X Y=%02X S=%02X stack", m.cpu().a(), m.cpu().x(),
				m.cpu().y(), m.cpu().s()));
			for (int a = 0x101 + m.cpu().s(); a < 0x200 && a < 0x109 + m.cpu().s(); a++) {
				sb.append(String.format(" %02X", m.ram()[a]));
			}
			sb.append(String.format("%n  stop: %s after %d%n", r.stop(), r.steps()));
			if (dumps != null) {
				Files.write(dumps.resolve(f.getName() + ".ram"), m.ram());
			}
		}
		catch (Exception e) {
			sb.append("  failed: ").append(e).append('\n');
		}
		return sb.toString();
	}
}
