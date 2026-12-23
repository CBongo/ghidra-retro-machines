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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** The machine a {@link C64BootRun} ended with, for {@link C64DiskBootLoader} (bead grm-5c93.5). */
final class C64BootState implements C64MachineState {

	/** Where an idle 1541 waits for work, in its ROM. */
	private static final int DRIVE_IDLE = 0xEBE7;
	private static final int VIC_REGISTERS = 47;

	private final C64BootRun run;
	private final C64BootRun.Result result;

	C64BootState(C64BootRun run, C64BootRun.Result result) {
		this.run = run;
		this.result = result;
	}

	/** The stages, in order. */
	List<C64BootRun.Stage> stages() {
		return result.stages();
	}

	/** Every time the drive was told to run code, in order. */
	List<Cbm1541Dos.Delivery> deliveries() {
		return run.dos().deliveries();
	}

	/** One line for stage {@code index}, numbered from 1. */
	String stageText(int index) {
		C64BootRun.Stage s = result.stages().get(index);
		return String.format(Locale.ROOT, "stage %d: %s%s", index + 1, s.description(),
			s.entry() < 0 ? "" : String.format(Locale.ROOT, ", went on at $%04X", s.entry()));
	}

	@Override
	public String source() {
		return "disk-boot";
	}

	@Override
	public String machine() {
		return "C64";
	}

	@Override
	public String title() {
		StringBuilder sb = new StringBuilder("C64 after booting this disk (LOAD\"*\",8,1 and RUN)");
		for (int i = 0; i < result.stages().size(); i++) {
			sb.append('\n').append(stageText(i));
		}
		return sb.append("\nStopped: ").append(result.stop()).toString();
	}

	@Override
	public String memoryNote() {
		return "The RAM image is what the boot left there. Timing is only rough, and NMIs and the " +
			"drive's own CPU are not modelled.";
	}

	@Override
	public Map<String, String> sourceInfo() {
		Map<String, String> info = new LinkedHashMap<>();
		info.put("Boot.Stages", Integer.toString(result.stages().size()));
		for (int i = 0; i < result.stages().size(); i++) {
			info.put(String.format(Locale.ROOT, "Boot.Stage%02d", i + 1), stageText(i));
		}
		info.put("Boot.Stop", result.stop());
		info.put("Boot.Instructions", Long.toString(result.steps()));
		return info;
	}

	@Override
	public Cpu mainCpu() {
		var cpu = run.cpu();
		return new Cpu(-1, cpu.a(), cpu.x(), cpu.y(), cpu.s(), cpu.pc(), cpu.p());
	}

	@Override
	public byte[] ram() {
		return run.ram().clone();
	}

	@Override
	public int portData() {
		return run.portData();
	}

	@Override
	public int portDdr() {
		return run.portDdr();
	}

	@Override
	public int exrom() {
		return 0;
	}

	@Override
	public int game() {
		return 0;
	}

	@Override
	public Cart cart() {
		return Cart.NONE;
	}

	/** The ports and latches as the program last wrote them, the timers as they stood. */
	@Override
	public Cia cia(String name) {
		boolean first = name.equals("CIA1");
		int b = first ? 0xDC00 : 0xDD00;
		C64BootCia timers = run.cia(first ? 1 : 2);
		int latchA = run.ioRegister(b + 4) | run.ioRegister(b + 5) << 8;
		int latchB = run.ioRegister(b + 6) | run.ioRegister(b + 7) << 8;
		return new Cia(run.ioRegister(b), run.ioRegister(b + 1), run.ioRegister(b + 2),
			run.ioRegister(b + 3), timers.count(0), timers.count(1), timers.control(0),
			timers.control(1), latchA, latchB, timers.mask());
	}

	@Override
	public byte[] vicRegisters() {
		byte[] regs = new byte[VIC_REGISTERS];
		for (int i = 0; i < regs.length; i++) {
			regs[i] = (byte) run.ioRegister(0xD000 + i);
		}
		return regs;
	}

	/** Drive 8 when the program gave it code to run. */
	@Override
	public List<Integer> driveIndices() {
		List<Integer> drives = new ArrayList<>();
		if (!deliveries().isEmpty()) {
			drives.add(0);
		}
		return drives;
	}

	/** The PC of the last code delivered: the drive did not run it, so nothing else is known. */
	@Override
	public Cpu driveCpu(int index) {
		int pc = DRIVE_IDLE;
		for (Cbm1541Dos.Delivery d : deliveries()) {
			pc = d.entry() < 0 ? pc : d.entry();
		}
		return new Cpu(-1, -1, -1, -1, -1, pc, -1);
	}

	@Override
	public int driveType(int index) {
		return 1541;
	}

	@Override
	public byte[] driveRam(int index) {
		return run.dos().ram().clone();
	}
}
