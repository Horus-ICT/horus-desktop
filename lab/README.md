# Malware lab

Measures what Horus Shield for Windows really recognises, on real samples, next to Defender. It runs on a personal computer
inside a throwaway virtual machine called `horus-lab`. Real malware never goes to CI, to this repository or to a normal PC.

| Where | Step | What it does |
| --- | --- | --- |
| Real computer (`host/`) | `1 - Make the lab` | Makes the machine from the Windows file in Downloads. No clipboard, dragging, USB or shared folder |
| Inside the machine (`vm/`) | `1-prepare` (as administrator) | Installs the published Horus Shield and 7-Zip, updates both lists |
| Inside | `2-get-samples` | Downloads samples from MalwareBazaar. They stay encrypted. The person types their own key; it is not saved |
| Real computer | `2 - Cut the network` | Removes the network card and keeps a clean copy |
| Inside | `3-test-files` | Unpacks and judges the files with Horus and with Defender, plus ordinary Windows files. **Runs nothing** |
| Real computer | `3 - Take the result picture` | A picture of the screen is the only thing that leaves the machine |
| Inside | `4-watch` | Watches Horus's guard and test documents while the person opens one sample |
| Real computer | `4 - Back to clean` | After every sample |

The scripts refuse to run outside VirtualBox, and refuse to unpack while a network is connected.

Reading the result: Horus's list is built partly from MalwareBazaar, so samples **newer than the list** are the fair number.
Defender is measured from its command line without the internet, so without its cloud and without watching the program run:
its real protection is better than the number shown here.
