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
package retromachines.cbm;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.LoadSpec;

import retromachines.descriptor.DescriptorResources;

/**
 * Loader for VICE 3.x snapshots ({@code .vsf}) of a Commodore 64 (beads grm-hqa, grm-pecl). The
 * Programs it makes and the {@code EMUSTATE.*} Program Info keys are those of
 * {@link AbstractC64StateLoader}; this class only recognizes the file and has {@link VsfSnapshot}
 * parse it.
 *
 * <p>A monitor-dump snapshot carries no ROM. A cartridge's ROM is mapped when the snapshot has it in
 * a generic cartridge module. A drive gets a Program when the snapshot has its {@code DRIVECPU<n>}
 * module (unit {@code 8 + n}); the model is VICE's drive type.
 *
 * <p>Keys only a snapshot has: {@code EMUSTATE.VICE.Version} ({@code unknown} for an old file),
 * {@code EMUSTATE.Modules} (comma-separated, file order) and {@code EMUSTATE.Glue.Raw} (the bytes
 * of the GLUE (C64GLUE) module as hex digits). {@code EMUSTATE.Source} is {@code vice-snapshot}.
 *
 * <p><b>Module names drift between VICE builds</b>: {@code MAINC64CPU} 1.5 is {@code MAINCPU}
 * 1.4, {@code VIC-IISC} 1.4 is {@code VIC-II} 1.3, {@code C64GLUE} is {@code GLUE}; the renamed
 * forms are accepted. Validation lives in {@link #load}: a module this loader needs at a major
 * version it does not know fails the import with a message naming the module and version.
 */
public class C64VsfSnapshotLoader extends AbstractC64StateLoader {
	/** Creates a loader for C64 VICE snapshots. */
	public C64VsfSnapshotLoader() {
	}

	/** The loader name shown by Ghidra. */
	public static final String NAME = "VICE C64 Snapshot (.vsf)";

	private static final String FALLBACK_LANGUAGE_ID = "6502:LE:16:nmos";
	private static final String COMPILER_SPEC_ID = "default";
	private static final int HEAD = 37;

	/** Returns the display name registered for this loader. */
	@Override
	public String getName() {
		return NAME;
	}

	/** Accepts files with the VICE snapshot magic naming a C64 machine. */
	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		if (provider.length() < HEAD) {
			return specs;
		}
		if (VsfSnapshot.looksLikeC64(provider.readBytes(0, HEAD))) {
			DescriptorResources.addLoadSpecs(this, getMapPath(), FALLBACK_LANGUAGE_ID,
				COMPILER_SPEC_ID, false, specs);
		}
		return specs;
	}

	@Override
	protected C64MachineState readState(ImporterSettings settings) throws IOException {
		ByteProvider provider = settings.provider();
		return VsfSnapshot.parse(provider.readBytes(0, provider.length()));
	}
}
