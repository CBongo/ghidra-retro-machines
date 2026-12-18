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

/**
 * Dialect-agnostic BASIC token lookup. The result shape supports both ordinary one-byte
 * tokens and configured two-byte prefix pages (for example BASIC 7 {@code $CE}/{@code $FE}
 * tokens), while preserving unrecognized complete prefix pairs as one raw two-byte unit.
 */
interface BasicTokenLookup {

	/** A token or raw unit. {@code name} is null for a complete but unrecognized configured
	 *  prefix pair, or for a configured prefix truncated by the end of the line (one byte);
	 *  callers render all {@code bytesConsumed} bytes literally.
	 * <p>
	 * {@code tokenEnum} types a one-byte token; {@code pageEnum} types the selector byte of
	 *  a two-byte prefix pair (its first byte stays a plain byte). Either may be null.
	 */
	record Match(int bytesConsumed, String name, ghidra.program.model.data.Enum tokenEnum,
			ghidra.program.model.data.Enum pageEnum) {
		/** A match carrying no enum (name only). */
		Match(int bytesConsumed, String name) {
			this(bytesConsumed, name, null, null);
		}
	}

	/**
	 * Attempts to match a token starting at {@code data[offset]}. Returns {@code null}
	 * if the byte(s) at {@code offset} do not start a recognized token (either because
	 * the byte is below the dialect's token range, or because it falls in a gap the
	 * dialect does not assign -- e.g. BASIC 2 leaves {@code $CC}-{@code $FF} unassigned).
	 */
	Match lookup(byte[] data, int offset);
}
