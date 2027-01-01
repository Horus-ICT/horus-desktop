# The file model

Decides whether a program Windows does not vouch for looks like malware, on the computer, without running it or sending anything. Used by the file check, the quick scan and the guard's look at new files (`core/src/filelook.cpp`).

## What it is
- `core/src/pefacts.cpp` measures 2,191 numbers in a program: size, byte counts, entropy, words in its text, headers, sections, the functions it asks Windows for, what it offers, and the build tools' mark. Broken files are read by fixed rules; nothing is trusted about its own sizes.
- `core/src/filemodel.cpp` runs the model: 2,113 small decision trees, `core/data/file-model.bin` (3.7 MB), inside `horus-scan.exe` and `horus-guard.exe` as a resource. Under a millisecond for a small program, 0.4 s for 57 MB. A bigger program than 64 MB is not judged by it, and that is said.
- Two levels for each kind of program (32-bit, 64-bit, .NET): "danger" (score 75) and "suspicious" (score 40). They were set from ordinary programs in weeks kept apart for that.
- A program with a signature Windows trusts is not called malware by the model. The known malware list still is the first word, and its words stay different: "matches known malware" is said only for the list.
- With the model, the two coarse signs it replaces (packed code, two injection calls) are left out, and a program without a signature is no longer "suspicious" for that alone.

## Where it comes from
Trained by Horus on [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) (Apache 2.0): measurements of files seen from September 2023 to December 2024, never the files. Not its ready model: that one needs Python libraries' exact behaviour. The numbers are measured by the same C++ in training and in the app (`ml/bridge.cpp`).

- Learning: 1,034,761 files of the first 46 weeks, and 8,747 programs without a signature that people really install, each counted twenty times. These come from Microsoft's winget list (the newest `.exe` or `.zip` of 18,000 packages, downloaded on GitHub's machines, checked against the list's SHA-256, measured, never run). Without them the first model suspected the 7-Zip installer and called Horus's own guard malware; the alarm in CI caught it.
- When to stop and the levels: 161,894 files of the next 6 weeks. Result: the 12 weeks after, never used before.

## Result on the 12 later weeks (135,012 files)
| | Before (rules) | File model |
| --- | --- | --- |
| Malware shown | 32% | 86.8% (58,621 of 67,578) |
| of it called danger | 0.3% | 83.0% |
| Ordinary programs shown | 3.4% | 0.12% (84 of 67,434) |
| of it called danger | | 0.05% (32) |
| Ordinary programs without a signature shown | | 0.27% (80 of 29,719) |
| "Challenge" set: malware that antivirus programs missed at first | 35% | 40.6% |

On 906 installers and programs without a signature from makers the model never learned from (the harder question, because most are little known): 15 shown (1.7%), 9 of them called danger. About half of what people download is signed and is not asked about.

The levels could show 90.5% of malware for 3.3% of those downloads wrongly shown. Fewer wrong alarms were chosen: a person who is warned about good programs stops listening.

"Before" was measured on a tenth of the same weeks.

## Does the app measure what the training did?
`ml/parity.py` reads real programs with the training data's own library and with the app. On a Windows runner: 4,575 programs, all numbers the same in 4,528, and one word count different in the other 47 (fixed since). `tests/test_filemodel.cpp` holds two hand-made programs to that library's numbers on every build.

## Limits
- The data ends in December 2024. Newer families are found only as far as they look like older ones. The model has to be trained again on newer data.
- Programs only (PE files). Scripts, documents and shortcuts go by the signs in `core/src/av.cpp`.
- About 6% of the malware in the data carries a signature of some kind; where Windows trusts it, the model is not asked.
- It looks at a file, not at what it does once it runs, and it does not stop a file from opening.
- Horus stays beside Windows Security, not instead of it.

## Doing it again
`ml/train.py` (train and measure), `ml/parity.py` (the reader against the library), `ml/clean_list.py` and `ml/clean_set.py` (the programs people install), `ml/real.py` (false alarms on installed programs), `ml/make_fixture.py` (the test files). `.github/workflows/file-model.yml` runs them on GitHub's machines when started by hand; it changes nothing in the repository.
