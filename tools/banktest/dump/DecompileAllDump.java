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
// Decompiles EVERY function of the program: one "DECALL FAILED" line per function the decompiler
// gives up on, and a total. With GRM_DECOMPILE_ALL_DIR set, also writes the C of all functions to
// <dir>/<program>.c, in address order, so that the output of two decompile.exe builds (or two
// extensions) can be compared with diff (bead grm-w2sn). Read-only.
package dump;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class DecompileAllDump extends GhidraScript {

	private static final int TIMEOUT_SECONDS = 60;

	@Override
	protected void run() throws Exception {
		String dir = System.getenv("GRM_DECOMPILE_ALL_DIR");
		boolean write = dir != null && !dir.isBlank();
		File file = write ? new File(dir, currentProgram.getName().replaceAll("[^A-Za-z0-9_#]+", "_") + ".c")
				: File.createTempFile("decall", ".c");
		DecompInterface ifc = new DecompInterface();
		ifc.toggleJumpLoads(true);
		int total = 0;
		int failed = 0;
		try (PrintWriter out = new PrintWriter(file, StandardCharsets.UTF_8)) {
			ifc.openProgram(currentProgram);
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				if (f.isExternal()) {
					continue;
				}
				total++;
				DecompileResults res = ifc.decompileFunction(f, TIMEOUT_SECONDS, monitor);
				out.println("//// " + f.getEntryPoint().toString(true));
				if (res.decompileCompleted()) {
					out.println(res.getDecompiledFunction().getC());
					continue;
				}
				failed++;
				String msg = String.valueOf(res.getErrorMessage()).trim().replace('\n', ' ');
				out.println("FAILED: " + msg);
				println("DECALL FAILED " + currentProgram.getName() + " " + f.getEntryPoint().toString(true) +
					": " + msg);
			}
		}
		finally {
			ifc.dispose();
		}
		if (!write && !file.delete()) {
			file.deleteOnExit();
		}
		println("DECALL " + currentProgram.getName() + " total=" + total + " failed=" + failed);
	}
}
