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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.MalformedInputException;
import java.nio.charset.UnmappableCharacterException;
import java.util.Arrays;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.AbstractStringDataType;
import ghidra.program.model.data.DataTypeDisplayOptions;
import ghidra.program.model.data.RenderUnicodeSettingsDefinition;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.data.StringRenderBuilder;
import ghidra.program.model.data.StringRenderParser.StringParseException;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.WrappedMemBuffer;
import retromachines.text.PetsciiMapper;

/**
 * A {@link StringDataInstance} that shows PETSCII control codes, and bytes with no Unicode glyph,
 * by their petcat names ({@code {clr}}, {@code {$cc}}; bead grm-g3wi, docs/petscii.md). Every
 * other byte is decoded and rendered as Ghidra does it. Carriage return ($0D) stays an ordinary
 * line-break character. PETSCII has no curly braces, so on encode <code>{</code> always starts a
 * name. Default labels are still made from the unnamed text.
 */
final class PetsciiStringDataInstance extends StringDataInstance {

	private final AbstractStringDataType type;
	private final Settings settings;
	private final MemBuffer memory;
	/** An offcut instance ignores the translation of the whole string. */
	private final boolean offcut;

	PetsciiStringDataInstance(AbstractStringDataType type, Settings settings, MemBuffer memory,
			int length) {
		this(type, settings, memory, length, false);
	}

	private PetsciiStringDataInstance(AbstractStringDataType type, Settings settings,
			MemBuffer memory, int length, boolean offcut) {
		super(type, settings, memory, length);
		this.type = type;
		this.settings = settings;
		this.memory = memory;
		this.offcut = offcut;
	}

	private static PetsciiMapper mapper() {
		try {
			return PetsciiMapper.load();
		}
		catch (IOException e) {
			throw new UncheckedIOException(e);
		}
	}

	private PetsciiMapper.Variant variant() {
		return "x-petscii-shifted".equals(getCharsetName()) ? PetsciiMapper.Variant.SHIFTED_LOWERCASE
				: PetsciiMapper.Variant.UNSHIFTED_GRAPHICS;
	}

	/** The name a byte is shown by, or {@code null} if its decoded character is shown. */
	private static String nameFor(PetsciiMapper mapper, PetsciiMapper.Variant variant, int b) {
		int codePoint = mapper.toDisplayUnicode(b, variant).codePointAt(0);
		boolean unprintable =
			codePoint == 0xFFFD || (Character.isISOControl(codePoint) && codePoint != '\r');
		return unprintable ? mapper.toDisplayEscaped(b, variant) : null;
	}

	/** The string's bytes without trimmed trailing nulls, or {@code null} if unreadable. */
	private byte[] stringBytes() {
		if (getDataLength() < 0 || !memory.isInitializedMemory()) {
			return null;
		}
		int length = getStringLength();
		byte[] bytes = new byte[length >= 0 ? length : getDataLength()];
		if (memory.getBytes(bytes, 0) != bytes.length) {
			return null;
		}
		int end = bytes.length;
		if (type.getStringLayout().shouldTrimTrailingNulls()) {
			while (end > 0 && bytes[end - 1] == 0) {
				end--;
			}
		}
		return Arrays.copyOf(bytes, end);
	}

	@Override
	public String getStringValue() {
		byte[] bytes = stringBytes();
		if (bytes == null) {
			return super.getStringValue();
		}
		PetsciiMapper mapper = mapper();
		PetsciiMapper.Variant variant = variant();
		StringBuilder value = new StringBuilder(bytes.length);
		for (byte b : bytes) {
			String name = nameFor(mapper, variant, b & 0xFF);
			value.append(name != null ? name : mapper.toDisplayUnicode(b, variant));
		}
		return value.toString();
	}

	private boolean showsTranslation() {
		return !offcut && isShowTranslation() && getTranslatedValue() != null;
	}

	@Override
	public String getStringRepresentation() {
		return showsTranslation() ? super.getStringRepresentation() : namedRepresentation();
	}

	@Override
	public String getStringRepresentation(boolean originalOrTranslated) {
		return originalOrTranslated ? namedRepresentation()
				: super.getStringRepresentation(originalOrTranslated);
	}

	/**
	 * Ghidra's rendering of each run of ordinary bytes, with the names joined into the quoted
	 * text.
	 */
	private String namedRepresentation() {
		byte[] bytes = stringBytes();
		if (bytes == null) {
			return super.getStringRepresentation(true);
		}
		PetsciiMapper mapper = mapper();
		PetsciiMapper.Variant variant = variant();
		StringBuilder out = new StringBuilder();
		boolean quoted = false;
		int i = 0;
		while (i < bytes.length) {
			String name = nameFor(mapper, variant, bytes[i] & 0xFF);
			if (name != null) {
				if (!quoted) {
					out.append(out.length() == 0 ? "\"" : ",\"");
					quoted = true;
				}
				out.append(name);
				i++;
				continue;
			}
			int end = i + 1;
			while (end < bytes.length && nameFor(mapper, variant, bytes[end] & 0xFF) == null) {
				end++;
			}
			String run = render(Arrays.copyOfRange(bytes, i, end));
			if (quoted && run.startsWith("\"")) {
				run = run.substring(1);
			}
			else {
				if (quoted) {
					out.append('"');
				}
				if (out.length() != 0) {
					out.append(',');
				}
			}
			quoted = run.endsWith("\"");
			out.append(run, 0, quoted ? run.length() - 1 : run.length());
			i = end;
		}
		if (quoted) {
			out.append('"');
		}
		return out.length() == 0 ? "\"\"" : out.toString();
	}

	private String render(byte[] bytes) {
		StringRenderBuilder renderer = new StringRenderBuilder(Charset.forName(getCharsetName()), 1,
			StringRenderBuilder.DOUBLE_QUOTE);
		renderer.decodeBytesUsingCharset(ByteBuffer.wrap(bytes),
			RenderUnicodeSettingsDefinition.RENDER.getEnumValue(settings), false);
		return renderer.build();
	}

	/** Default labels keep the decoded text, in which control codes only separate words. */
	@Override
	public String getLabel(String prefixStr, String abbrevPrefixStr, String defaultStr,
			DataTypeDisplayOptions options) {
		String text = super.getStringValue();
		if (text == null || options.useAbbreviatedForm() || showsTranslation()) {
			return super.getLabel(prefixStr, abbrevPrefixStr, defaultStr, options);
		}
		return text.isEmpty() ? prefixStr : makeStringLabel(prefixStr, text, options);
	}

	@Override
	public StringDataInstance getByteOffcut(int byteOffset) {
		int length = getDataLength();
		if (byteOffset < 0 || byteOffset >= length) {
			return NULL_INSTANCE;
		}
		if (byteOffset == 0) {
			return this;
		}
		return new PetsciiStringDataInstance(type, settings,
			new WrappedMemBuffer(memory, byteOffset), length - byteOffset, true);
	}

	@Override
	public byte[] encodeReplacementFromStringValue(CharSequence value)
			throws CharacterCodingException {
		PetsciiMapper mapper = mapper();
		PetsciiMapper.Variant variant = variant();
		Charset charset = Charset.forName(getCharsetName());
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		String text = value.toString();
		int i = 0;
		while (i < text.length()) {
			if (text.charAt(i) == '{') {
				int close = text.indexOf('}', i);
				bytes.write(byteForName(mapper, variant, text, i, close));
				i = close + 1;
				continue;
			}
			int end = text.indexOf('{', i);
			end = end < 0 ? text.length() : end;
			ByteBuffer run = charset.newEncoder().encode(CharBuffer.wrap(text, i, end));
			while (run.hasRemaining()) {
				bytes.write(run.get());
			}
			i = end;
		}
		// Byte literals let the base class apply the string layout (terminator, padding, fit).
		StringBuilder literals = new StringBuilder();
		for (byte b : bytes.toByteArray()) {
			literals.append(literals.length() == 0 ? "" : ",").append(byteLiteral(b & 0xFF));
		}
		try {
			return super.encodeReplacementFromStringRepresentation(
				literals.length() == 0 ? "\"\"" : literals);
		}
		catch (StringParseException e) {
			throw new IllegalStateException(e);
		}
	}

	@Override
	public byte[] encodeReplacementFromStringRepresentation(CharSequence repr)
			throws MalformedInputException, UnmappableCharacterException, StringParseException {
		PetsciiMapper mapper = mapper();
		PetsciiMapper.Variant variant = variant();
		String text = repr.toString();
		StringBuilder expanded = new StringBuilder(text.length());
		boolean quoted = false;
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			if (quoted && c == '{') {
				int close = text.indexOf('}', i);
				int b = byteForName(mapper, variant, text, i, close);
				expanded.append("\",").append(byteLiteral(b)).append(",\"");
				i = close;
				continue;
			}
			if (quoted && Character.isHighSurrogate(c) && i + 1 < text.length()) {
				// Ghidra's parser encodes one char at a time, so it cannot take a surrogate pair.
				ByteBuffer glyph =
					Charset.forName(getCharsetName()).encode(CharBuffer.wrap(text, i, i + 2));
				expanded.append("\",").append(byteLiteral(glyph.get() & 0xFF)).append(",\"");
				i++;
				continue;
			}
			expanded.append(c);
			if (quoted && c == '\\' && i + 1 < text.length()) {
				expanded.append(text.charAt(++i));
			}
			else if (c == '"') {
				quoted = !quoted;
			}
		}
		return super.encodeReplacementFromStringRepresentation(expanded);
	}

	private static String byteLiteral(int b) {
		return String.format("%02Xh", b);
	}

	/**
	 * The byte named by {@code text[open..close]}: any name in the petcat table, or {@code {$xx}}
	 * for any byte.
	 */
	private static int byteForName(PetsciiMapper mapper, PetsciiMapper.Variant variant,
			String text, int open, int close) {
		if (close < 0) {
			throw new IllegalArgumentException("Unterminated PETSCII name: " + text.substring(open));
		}
		String name = text.substring(open, close + 1);
		if (name.matches("\\{\\$[0-9a-fA-F]{2}\\}")) {
			return Integer.parseInt(name.substring(2, 4), 16);
		}
		for (int b = 0; b < 256; b++) {
			if (name.equals(mapper.toDisplayEscaped(b, variant))) {
				return b;
			}
		}
		throw new IllegalArgumentException("Unknown PETSCII name: " + name);
	}
}
