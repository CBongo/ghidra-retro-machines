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

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.listing.Program;

import retromachines.support.RetroAnalysisDefaults;

/**
 * The analysis options that the loaders set for a TMS9900 program (bead grm-1.12.37). Of
 * {@link RetroAnalysisDefaults} only the part about switches holds here; the rest is for the 6502.
 */
final class TiAnalysisDefaults {

	/**
	 * The stock analyzer goes through two functions at a time, and gives a constant the size with which it is
	 * read first. Parsec reads the words at &gt;6032 and &gt;6034 in both sizes, so that the listing differed
	 * from one import to the next.
	 */
	static final String CONSTANT_THREADS = "Basic Constant Reference Analyzer.Max Threads";

	private TiAnalysisDefaults() {
	}

	static void apply(Program program, MessageLog log, String loaderName) {
		RetroAnalysisDefaults.replaceContiguousScan(program, log, loaderName);
		program.getOptions(Program.ANALYSIS_PROPERTIES).setInt(CONSTANT_THREADS, 1);
	}
}
