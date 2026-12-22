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
package retromachines.descriptor;

import java.io.IOException;
import java.util.function.Supplier;

import ghidra.util.exception.CancelledException;

/**
 * The machine a multi-machine loader is working for, for the duration of one call. The shared
 * loader reaches its descriptor through {@code getMapPath()}, which takes no arguments, and Ghidra
 * reuses one loader instance across imports and threads, so the choice is held per thread.
 *
 * @param <M> the loader's machine type
 */
public final class CurrentMachine<M> {

	/** An import step that may fail the way {@code load()} does. */
	@FunctionalInterface
	public interface LoadStep {
		void run() throws IOException, CancelledException;
	}

	@SuppressWarnings("ThreadLocalUsage") // each loader holds its CurrentMachine in a static field
	private final ThreadLocal<M> current = new ThreadLocal<>();

	/** The machine of the enclosing call, or {@code fallback} outside one. */
	public M orElse(M fallback) {
		M m = current.get();
		return m == null ? fallback : m;
	}

	/** Runs {@code body} with {@code machine} current, then restores the previous one. */
	public <T> T call(M machine, Supplier<T> body) {
		M saved = enter(machine);
		try {
			return body.get();
		}
		finally {
			restore(saved);
		}
	}

	/** As {@link #call}, for a step that throws what {@code load()} throws. */
	public void load(M machine, LoadStep step) throws IOException, CancelledException {
		M saved = enter(machine);
		try {
			step.run();
		}
		finally {
			restore(saved);
		}
	}

	private M enter(M machine) {
		M saved = current.get();
		current.set(machine);
		return saved;
	}

	private void restore(M saved) {
		if (saved == null) {
			current.remove();
		}
		else {
			current.set(saved);
		}
	}
}
