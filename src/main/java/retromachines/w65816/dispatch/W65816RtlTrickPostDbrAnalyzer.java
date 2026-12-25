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
package retromachines.w65816.dispatch;

import ghidra.app.services.AnalysisPriority;
import ghidra.program.model.listing.Program;

import retromachines.w65816.W65816DataBankAnalyzer;
import retromachines.w65816.W65816UsualDbr;

/**
 * The {@link W65816RtlTrickAnalyzer} pass again, just after {@link W65816DataBankAnalyzer}
 * (grm-gipk.17), for tables that are not in the program bank: Faceball 2000 runs with data bank $03
 * and has its dispatchers in $02. The counterpart of {@link W65816RtsTrickPostDbrAnalyzer}, which
 * says why the first pass stays where it is and when the usual data bank is tried.
 */
public class W65816RtlTrickPostDbrAnalyzer extends W65816RtlTrickAnalyzer {

	private static final String NAME = "65816 RTL Trick Dispatch (after Data Bank)";
	private static final String DESCRIPTION =
		"Re-runs 65816 RTL Trick Dispatch after the 65816 Data Bank analyzer, for tables that are " +
			"not in the program bank (grm-gipk.17).";

	public W65816RtlTrickPostDbrAnalyzer() {
		super(NAME, DESCRIPTION,
			AnalysisPriority.REFERENCE_ANALYSIS.before().before().before());
	}

	@Override
	protected int usualBank(Program program) {
		return W65816UsualDbr.of(program);
	}
}
