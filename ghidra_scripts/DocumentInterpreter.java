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
// Writes documentation in Markdown for the bytecode interpreters of the current program: script
// languages, virtual machines and music drivers (bead grm-m36q.2). It says how each reads its
// streams, what every opcode does and where it is used, and what is kept in memory for each voice.
// What the analysis does not know is marked, with a line to fill in. Names come from the game
// descriptor when it has them. Run it after the auto-analysis; the program is not changed.
//
// When the analysis does not report an interpreter, put the cursor in the routine that jumps to
// the opcode handlers and choose "At the cursor", or give at=<address>.
//
// Headless:  -postScript DocumentInterpreter.java <file.md> [at=<address>] [decompile]
//   at=        only the interpreter whose dispatching routine or table is there
//   decompile  add each handler as decompiled
//
//@category RetroMachines
//@menupath Tools.Retro Machines.Document Interpreter

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

import retromachines.dispatch.InterpreterDocument;

public class DocumentInterpreter extends GhidraScript {

	private static final String ALL = "All that the analysis found";
	private static final String HERE = "At the cursor";

	@Override
	protected void run() throws Exception {
		if (currentProgram == null) {
			printerr("no program is open");
			return;
		}
		File file = null;
		Address at = null;
		boolean decompile = false;
		for (String arg : getScriptArgs()) {
			if (arg.equals("decompile")) {
				decompile = true;
			}
			else if (arg.startsWith("at=")) {
				at = currentProgram.getAddressFactory().getAddress(arg.substring(3));
				if (at == null) {
					printerr("not an address: " + arg.substring(3));
					return;
				}
			}
			else {
				file = new File(arg);
			}
		}
		if (file == null) {
			if (isRunningHeadless()) {
				printerr("give the file to write, such as interpreter.md");
				return;
			}
			if (askChoice("Document Interpreter", "Which interpreters?", List.of(ALL, HERE), ALL)
					.equals(HERE)) {
				at = currentAddress;
			}
			decompile = askYesNo("Document Interpreter", "Add each handler as decompiled?");
			file = askFile("Document Interpreter", "Write");
			if (file.exists() && !askYesNo("Document Interpreter",
				file + " exists. Replace it?")) {
				return;
			}
		}
		String text = InterpreterDocument.of(currentProgram, at, decompile, monitor);
		if (text == null) {
			printerr(at == null
					? "no interpreter found; give the address of the jump to the opcode handlers"
					: "no jump at " + at + " that is chosen by a byte from a stream");
			return;
		}
		Files.writeString(file.toPath(), text, StandardCharsets.UTF_8);
		println("wrote " + file);
	}
}
