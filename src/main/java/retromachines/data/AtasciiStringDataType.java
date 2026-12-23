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

import ghidra.program.model.data.AbstractStringDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.StringLayoutEnum;

/** Atari text (fixed length, ATASCII) (bead grm-1.11.10), in charset {@code x-atascii}. */
public class AtasciiStringDataType extends AbstractStringDataType {

	/** Shared built-in instance used by Ghidra's data-type registration. */
	public static final AtasciiStringDataType dataType = new AtasciiStringDataType();

	/** Creates the built-in data type without a data-type manager. */
	public AtasciiStringDataType() {
		this(null);
	}

	/**
	 * Creates this data type associated with the supplied manager.
	 *
	 * @param dtm the data-type manager, or {@code null} for an unmanaged instance
	 */
	public AtasciiStringDataType(DataTypeManager dtm) {
		super("AtasciiString", "atascii", "ATARI", "ATR", "at", "Atari text (fixed length, ATASCII)", "x-atascii", CharDataType.dataType,
			StringLayoutEnum.FIXED_LEN, dtm);
	}

	@Override
	@SuppressWarnings("ReferenceEquality") // same manager instance is the contract
	public DataType clone(DataTypeManager dtm) {
		return dtm == getDataTypeManager() ? this : new AtasciiStringDataType(dtm);
	}
}
