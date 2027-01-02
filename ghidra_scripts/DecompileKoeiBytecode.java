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
// Makes a program of the bytecode in one of Koei's NES games and has Ghidra decompile it (bead
// grm-m36q.27). Koei compiled C to bytecode: Romance of the Three Kingdoms, Nobunaga's Ambition,
// Bandit Kings of Ancient China, L'Empereur, Gemfire, Genghis Khan and Uncharted Waters have it.
// So has Win, Lose or Draw, which is not by Koei.
//
// Run it in the analyzed 6502 program of the game, which is not changed. The new program is saved
// beside it as "<name> bytecode" and opened. Its routines are at the same addresses, so names that
// you give in one program are easy to find in the other. Names that you gave in the 6502 program
// before are taken over.
//
// Headless:  -postScript DecompileKoeiBytecode.java [<file.c>]
//   file.c   also write every routine, decompiled, to this file
//
//@category RetroMachines
//@menupath Tools.Retro Machines.Decompile Koei Bytecode

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.ProgramManager;
import ghidra.framework.model.DomainFolder;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;

import retromachines.koei.KoeiBytecodeProgram;

public class DecompileKoeiBytecode extends GhidraScript {

	private static final int DECOMPILE_SECONDS = 30;

	@Override
	protected void run() throws Exception {
		if (currentProgram == null) {
			popup("Open the 6502 program of the game first.");
			return;
		}
		String name = currentProgram.getName() + " bytecode";
		Program program = KoeiBytecodeProgram.create(currentProgram, name, this,
			text -> println(text), monitor);
		if (program == null) {
			popup("This program does not have the interpreter of Koei's games.");
			return;
		}
		try {
			GhidraProgramUtilities.markProgramAnalyzed(program);
			String[] args = getScriptArgs();
			if (args.length > 0) {
				write(program, new File(args[0]));
			}
			save(program, name);
		}
		finally {
			program.release(this);
		}
	}

	private void save(Program program, String name) throws Exception {
		DomainFolder folder = currentProgram.getDomainFile().getParent();
		if (folder == null) {
			println("The 6502 program is in no project, so the new one is not saved.");
		}
		else {
			String free = name;
			for (int n = 2; folder.getFile(free) != null; n++) {
				free = name + " " + n;
			}
			folder.createFile(free, program, monitor);
			println("Saved as " + program.getDomainFile().getPathname());
		}
		ProgramManager manager =
			state.getTool() == null ? null : state.getTool().getService(ProgramManager.class);
		if (manager != null) {
			manager.openProgram(program);
		}
	}

	private void write(Program program, File file) throws Exception {
		DecompInterface decompiler = new DecompInterface();
		int failed = 0;
		int written = 0;
		try (PrintWriter out = new PrintWriter(file, StandardCharsets.UTF_8)) {
			decompiler.openProgram(program);
			for (Function f : program.getFunctionManager().getFunctions(true)) {
				monitor.checkCancelled();
				if (program.getListing().getInstructionAt(f.getEntryPoint()) == null) {
					continue; // a native one
				}
				DecompileResults r =
					decompiler.decompileFunction(f, DECOMPILE_SECONDS, monitor);
				if (r.getDecompiledFunction() == null) {
					failed++;
					println(f.getEntryPoint() + ": not decompiled: " + r.getErrorMessage());
					continue;
				}
				written++;
				out.println("// " + f.getEntryPoint() + r.getDecompiledFunction().getC());
			}
		}
		finally {
			decompiler.dispose();
		}
		println(written + " routines written to " + file.getName() + ", " + failed + " failed");
	}
}
