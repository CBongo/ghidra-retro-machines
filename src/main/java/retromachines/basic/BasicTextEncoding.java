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
package retromachines.basic;

import java.io.IOException;
import java.util.function.IntFunction;

import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.data.TerminatedStringDataType;
import retromachines.data.PetsciiShiftedStringDataType;
import retromachines.data.PetsciiStringDataType;
import retromachines.data.TerminatedPetsciiShiftedStringDataType;
import retromachines.data.TerminatedPetsciiStringDataType;

import retromachines.text.PetsciiMapper;
/**
 * How a BASIC dialect's non-token bytes read as text: the display string of one byte, and the
 * string data types for a run of them (bead grm-1.10.30).
 */
@SuppressWarnings("ImmutableEnumChecker") // the fields are Ghidra's shared built-in data types
enum BasicTextEncoding {

	/** PETSCII, the uppercase + graphics set the CBM machines power up in. */
	PETSCII_UNSHIFTED(PetsciiStringDataType.dataType, TerminatedPetsciiStringDataType.dataType) {
		@Override
		IntFunction<String> renderer() throws IOException {
			return petsciiRenderer(PetsciiMapper.Variant.UNSHIFTED_GRAPHICS);
		}
	},
	/** PETSCII, the lowercase + uppercase set. */
	PETSCII_SHIFTED(PetsciiShiftedStringDataType.dataType,
			TerminatedPetsciiShiftedStringDataType.dataType) {
		@Override
		IntFunction<String> renderer() throws IOException {
			return petsciiRenderer(PetsciiMapper.Variant.SHIFTED_LOWERCASE);
		}
	},
	/**
	 * Plain ASCII with the high bit clear, which is how Applesoft stores program text (a high
	 * bit marks a token). Bytes outside $20-$7E get the {@code {$xx}} escape that
	 * {@link PetsciiMapper} uses.
	 */
	ASCII(StringDataType.dataType, TerminatedStringDataType.dataType) {
		@Override
		IntFunction<String> renderer() {
			return b -> b >= 0x20 && b <= 0x7e ? String.valueOf((char) b)
					: String.format("{$%02x}", b);
		}
	};

	private final DataType textType;
	private final DataType terminatedTextType;

	BasicTextEncoding(DataType textType, DataType terminatedTextType) {
		this.textType = textType;
		this.terminatedTextType = terminatedTextType;
	}

	/** The fixed-length string type for a text run. */
	DataType textType() {
		return textType;
	}

	/** The string type for a text run that absorbs the line's {@code $00} terminator. */
	DataType terminatedTextType() {
		return terminatedTextType;
	}

	/**
	 * The display string of one unsigned byte. Opened on demand, not with the dialect, because
	 * the PETSCII tables come from a bundled data file.
	 *
	 * @return the byte renderer
	 * @throws IOException if the encoding's tables cannot be read
	 */
	abstract IntFunction<String> renderer() throws IOException;

	private static IntFunction<String> petsciiRenderer(PetsciiMapper.Variant variant)
			throws IOException {
		PetsciiMapper petscii = PetsciiMapper.load();
		return b -> petscii.toDisplayEscaped(b, variant);
	}
}
