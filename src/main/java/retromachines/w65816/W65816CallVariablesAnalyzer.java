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
package retromachines.w65816;

import ghidra.app.services.AnalysisPriority;

/**
 * The second pass of {@link W65816CallDataAnalyzer} (bead grm-1.10.53): variables that a program
 * loads and passes to a system call by value, and those where it stores a result. It runs after the
 * operand references, which say where a variable is; what a constant address points to cannot wait
 * that long.
 */
public class W65816CallVariablesAnalyzer extends W65816CallDataAnalyzer {

	private static final String NAME = "Retro 65816 System Call Variables";
	private static final String DESCRIPTION =
		"Types and names the variables that a program passes to its system calls by value or " +
			"stores their results in (grm-1.10.53).";

	/** Creates the analyzer. */
	public W65816CallVariablesAnalyzer() {
		super(NAME, DESCRIPTION, AnalysisPriority.REFERENCE_ANALYSIS.after().after(), true);
	}
}
