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
package retromachines.vectors;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.util.List;

import org.junit.Test;

import retromachines.support.AbstractBundledLanguageTest;

/**
 * Runs a full set of TMS9900 vectors (bead grm-1.12.3), 1500 cases per instruction, against
 * {@code tms9900-vector-baseline-exhaustive.txt}. {@code tools/vectors/ti9900-vectors.py} makes the
 * set, in {@code build/tms9900-vectors} or where {@code GRM_TMS9900_VECTORS} says; without one this
 * fails rather than skips. See {@link Tms9900VectorHarnessSupport}.
 *
 * <p>To write the baseline anew:
 * {@code gradlew tms9900VectorTest -Dgrm.tms9900.regenerateExhaustiveBaseline=true}.
 */
public class Tms9900VectorExhaustiveTest extends AbstractBundledLanguageTest {

	private static final String VECTORS_DIR_ENV = "GRM_TMS9900_VECTORS";

	@Test
	public void fullSetMatchesCommittedBaseline() throws Exception {
		File root = new File(System.getProperty(MODULE_DIR_PROPERTY));
		String dir = System.getenv(VECTORS_DIR_ENV);
		File vectors = dir == null || dir.isBlank() ? new File(root, "build/tms9900-vectors")
				: new File(dir);
		if (!vectors.isDirectory()) {
			fail("no vectors in " + vectors + ", so nothing was checked. Make them with " +
				"tools/vectors/ti9900-vectors.py (needs MAME), or set " + VECTORS_DIR_ENV);
		}
		assertEquals("vector files in " + vectors, Tms9900VectorHarnessSupport.INSTRUCTIONS,
			VectorHarnessCommon.opcodeFilesIn(vectors).size());
		List<OpcodeBaseline> actual = new Tms9900VectorHarnessSupport().runAll(vectors);

		File baseline = new File(root,
			"src/test/resources/tms9900-vector-baseline-exhaustive.txt");
		if (Boolean.getBoolean("grm.tms9900.regenerateExhaustiveBaseline")) {
			Tms9900VectorHarnessSupport.writeBaseline(baseline, getClass().getSimpleName(), actual);
			return;
		}
		List<String> problems = OpcodeBaseline.compare(
			Tms9900VectorHarnessSupport.readBaseline(baseline), actual);
		assertTrue("baseline mismatch:\n" + String.join("\n", problems), problems.isEmpty());
	}
}
