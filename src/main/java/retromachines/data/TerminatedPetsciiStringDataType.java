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
package retromachines.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.AbstractStringDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.data.StringLayoutEnum;
import ghidra.program.model.mem.MemBuffer;

/**
 * Null-terminated PETSCII string, hardwired to the {@code x-petscii-unshifted} charset (bead
 * grm-1.4 Phase D) served by {@code retromachines.text.RetroCharsetProvider}. Mirrors
 * {@link ghidra.program.model.data.TerminatedStringDataType}'s structure exactly.
 */
public class TerminatedPetsciiStringDataType extends AbstractStringDataType {

	/** Shared built-in instance used by Ghidra's data-type registration. */
	public static final TerminatedPetsciiStringDataType dataType =
		new TerminatedPetsciiStringDataType();

	/** Creates the built-in data type without a data-type manager. */
	public TerminatedPetsciiStringDataType() {
		this(null);
	}

	/**
	 * Creates this data type associated with the supplied manager.
	 *
	 * @param dtm the data-type manager, or {@code null} for an unmanaged instance
	 */
	public TerminatedPetsciiStringDataType(DataTypeManager dtm) {
		super("TerminatedPetsciiString", // data type name
			"petscii", // mnemonic
			"PETSCII", // default label
			"PSTR", // default label prefix
			"ps", // default abbrev label prefix
			"PETSCII String (null terminated, unshifted/graphics)", // description
			"x-petscii-unshifted", // charset
			CharDataType.dataType, // replacement data type
			StringLayoutEnum.NULL_TERMINATED_UNBOUNDED, // StringLayoutEnum
			dtm// data type manager
		);
	}

	/**
	 * Returns this instance when it already belongs to {@code dtm}, otherwise creates a clone.
	 *
	 * @param dtm the target data-type manager
	 * @return this data type or an equivalent instance owned by {@code dtm}
	 */
	@Override
	@SuppressWarnings("ReferenceEquality") // same manager instance is the contract
	public DataType clone(DataTypeManager dtm) {
		if (dtm == getDataTypeManager()) {
			return this;
		}
		return new TerminatedPetsciiStringDataType(dtm);
	}

	@Override
	public StringDataInstance getStringDataInstance(MemBuffer buf, Settings settings, int length) {
		return new PetsciiStringDataInstance(this, settings, buf, length);
	}
}
