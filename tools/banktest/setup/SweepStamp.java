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
// Prints `SWEEPSTAMP <epoch-ms>` once the real postScript has finished on this program, so
// tools/banktest/snes-rom-sweep.sh can time each ROM inside a batched analyzeHeadless JVM (the
// difference between consecutive stamps is that ROM's import + analysis + script time). Read-only.
package setup;

import ghidra.app.script.GhidraScript;

public class SweepStamp extends GhidraScript {
	@Override
	protected void run() throws Exception {
		println("SWEEPSTAMP " + System.currentTimeMillis());
	}
}
