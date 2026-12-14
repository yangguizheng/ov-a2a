# OV-A2A v1.0.0

OV-A2A is a protocol for origin-verifiable multi-hop delegation with
monotonic scope attenuation and a forward-secure key exchange. This artifact
contains symbolic models, C benchmarks, archived results, and plotting code
for OV-A2A, its explicit-signature variant OV-A2A-Sig, and a shared-HMAC
baseline based on the C3 protocol of Donno et al. [C3 reference](https://arxiv.org/abs/2611.07050v1)

## Layout

| Path | Contents |
| --- | --- |
| `models/` | Tamarin theories for the shared-HMAC baseline, OV-A2A, and OV-A2A-Sig |
| `src/` | Local cryptography benchmarks, JSON-RPC serialization measurements, and a binary TCP loopback benchmark |
| `results/` | Archived Tamarin logs and benchmark JSON |
| `scripts/make_figures.py` | Latency, wire-size, and cost-breakdown figures |
| `SHA256SUMS.txt` | SHA-256 checksums for every other shipped file |

## Dependencies

- GNU Make, a C11 compiler on a POSIX system, and OpenSSL 3 development headers
  and `libcrypto`. The loopback benchmark also uses POSIX threads.
- Python 3.9 or later with NumPy and Matplotlib for figures.
- Tamarin Prover, Maude, and Graphviz for symbolic verification. The archived
  logs were generated with Tamarin 1.12.0 and Maude 3.5.1.
  [Tamarin installation guide](https://tamarin-prover.com/manual/master/book/002_installation.html)

## Build and run

Run these commands from the release root.

```sh
make all
make bench
make sig-bench
make loopback
```

The build uses `pkg-config libcrypto` when available. Set `OPENSSL_CFLAGS` and
`OPENSSL_LIBS` if OpenSSL is installed in a separate prefix.

The run targets write new measurements to `build/results/`. Each executable
accepts a JSON output path as its first argument. With no argument, it writes
the corresponding JSON filename in `results/`. Latency measurements depend
on the local hardware and software.

## Verify

```sh
shasum -a 256 -c SHA256SUMS.txt
make verify
```

The checksum command verifies the shipped files. The Make target runs Tamarin
on all three theories and prints their proof summaries. The archived baseline
has one verified executability lemma and four falsified security lemmas.
Each OV-A2A theory has 16 verified lemmas, including its two existential
key-disclosure controls.

## Generate figures

```sh
python3 -m pip install numpy matplotlib
make figures
```

The script reads the archived JSON from `results/` and writes three figures
in PDF and PNG formats under `figures/`. After running all three benchmarks,
use `make figures FIGURE_RESULTS_DIR=build/results` to plot new measurements.

## License

Released under the [MIT License](LICENSE).
