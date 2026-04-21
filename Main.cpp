#include <stdio.h>
#include <stdlib.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <cmath>
#include <map>
#include <climits>
#include <ctime>
#include <string>

using namespace std;

// إعدادات النظام
int RAM_SIZE = 4096;
unsigned long TimeOfAccess = 1;
int CurPageNum = 0;

map<int, int> psizes;

// ===== Page Structure =====
struct page {
    int pageNum;
    int validBit;
    unsigned long lastTimeAccessed;
};

// ===== Process Structure =====
struct Process {
    int pid;
    int size;
    page** pages;
};

vector<Process> processes;

// Markov transition table
map<int, map<int, int>> frequencyTable;

map<int, page*> pageLookup;
int previousPage = -1;

// ===== Record transitions =====
void recordTransition(int prevPage, int currentPage) {
    if (prevPage == -1) return;
    frequencyTable[prevPage][currentPage]++;
}

// ===== Markov Prediction =====
pair<int, double> predictNextPage(int currentPage) {
    if (!frequencyTable.count(currentPage)) {
        return {-1, 0.0};
    }

    int totalTransitions = 0;
    for (auto& entry : frequencyTable[currentPage]) {
        totalTransitions += entry.second;
    }

    if (totalTransitions == 0) return {-1, 0.0};

    int bestPage = -1;
    double bestProb = 0.0;

    for (auto& entry : frequencyTable[currentPage]) {
        double prob = (double)entry.second / totalTransitions;
        if (prob > bestProb) {
            bestProb = prob;
            bestPage = entry.first;
        }
    }

    if (bestProb < 0.3) {
        return {-1, bestProb};
    }

    return {bestPage, bestProb};
}

// ===== Find free frame =====
int findFreeFrame(vector<page*>& memory) {
    for (int i = 0; i < (int)memory.size(); i++) {
        if (memory[i] == NULL) return i;
    }
    return -1;
}

// ===== Victim selection =====
int findVictimPage(int currentPage, vector<page*>& memory) {
    int victim = -1;
    int lowestScore = INT_MAX;

    for (int i = 0; i < (int)memory.size(); i++) {
        if (memory[i] == NULL) continue;

        page* p = memory[i];
        int score = 0;

        if (frequencyTable[currentPage].count(p->pageNum)) {
            score = frequencyTable[currentPage][p->pageNum];
        }

        int recency = TimeOfAccess - p->lastTimeAccessed;
        score -= recency / 10;

        if (score < lowestScore) {
            lowestScore = score;
            victim = i;
        }
    }

    if (victim == -1) return rand() % memory.size();
    return victim;
}

// ===== Convert Address to Page Index =====
int lookupMemoryLoc(int loc, int pagesize, int maxSize) {
    if (loc < 0 || loc >= maxSize) return 0;
    int result = (int)ceil((float)loc / pagesize) - 1;
    return (result < 0) ? 0 : result;
}

// ===== Print Learned Markov Patterns =====
void printFrequencyTable() {
    cout << "\n========================================\n";
    cout << "LEARNED MARKOV PATTERNS (Transitions)\n";
    cout << "========================================\n";

    if (frequencyTable.empty()) {
        cout << "No patterns learned yet.\n";
        return;
    }

    for (auto& from : frequencyTable) {
        cout << "\nFrom Page " << from.first << ":\n";
        int total = 0;
        for (auto& t : from.second) total += t.second;

        for (auto& to : from.second) {
            double prob = (double)to.second / total;
            printf("  -> Page %d : %d times (Prob: %.2f%%)\n", to.first, to.second, prob * 100);
        }
    }
}

// ===== MAIN =====
int main(int argc, char** argv) {
    if (argc != 6) {
        printf("Usage: %s plist ptrace pagesize PREDICTIVE [+/-]\n", argv[0]);
        return -1;
    }

    srand(time(NULL));
    int pageSize = atoi(argv[3]);
    bool prePaging = (string(argv[5]) == "+");
    int totalFrames = RAM_SIZE / pageSize;

    printf("========================================\n");
    printf("Predictive Virtual Memory Manager (Markov-Based)\n");
    printf("========================================\n");
    printf("Page Size: %d bytes\n", pageSize);
    printf("Total RAM: %d bytes (%d frames)\n", RAM_SIZE, totalFrames);
    printf("Pre-paging: %s\n\n", prePaging ? "ON" : "OFF");

    // تحميل قائمة العمليات
    ifstream plist(argv[1]);
    if (!plist.is_open()) { printf("Error opening plist file\n"); return -1; }

    int pid, size;
    while (plist >> pid >> size) {
        Process p;
        p.pid = pid; 
        p.size = size;
        psizes[pid] = size;

        int numPages = ceil((float)size / pageSize);
        if (numPages < 1) numPages = 1;

        p.pages = new page*[numPages];
        for (int i = 0; i < numPages; i++) {
            p.pages[i] = new page();
            p.pages[i]->pageNum = CurPageNum++;
            p.pages[i]->validBit = 0;
            p.pages[i]->lastTimeAccessed = 0;
            pageLookup[p.pages[i]->pageNum] = p.pages[i];
        }
        processes.push_back(p);
    }
    plist.close();

    if (processes.empty()) {
        printf("No processes loaded\n");
        return -1;
    }

    vector<page*> mainMemory(totalFrames, NULL);
    
    ifstream ptrace(argv[2]);
    if (!ptrace.is_open()) { printf("Error opening ptrace file\n"); return -1; }

    int faultCounter = 0;
    int accessCount = 0;
    int pidAccess, addr;

    while (ptrace >> pidAccess >> addr) {
        accessCount++;
        if (pidAccess < 0 || pidAccess >= (int)processes.size()) continue;

        Process& proc = processes[pidAccess];
        int pageIndex = lookupMemoryLoc(addr, pageSize, proc.size);
        int maxPages = ceil((float)proc.size / pageSize);
        if (pageIndex >= maxPages) pageIndex = 0;

        page* current = proc.pages[pageIndex];
        int currentPage = current->pageNum;

        recordTransition(previousPage, currentPage);

        // Page Fault Handling
        if (current->validBit == 0) {
            faultCounter++;

            int victim = findVictimPage(currentPage, mainMemory);

            if (victim != -1 && mainMemory[victim] != NULL) {
                mainMemory[victim]->validBit = 0;
            }

            mainMemory[victim] = current;
            current->validBit = 1;
            current->lastTimeAccessed = TimeOfAccess++;

            // Markov Pre-paging Execution
            if (prePaging) {
                auto pred = predictNextPage(currentPage);
                int predicted = pred.first;
                
                if (predicted != -1 && pageLookup.count(predicted)) {
                    page* predictedPage = pageLookup[predicted];
                    if (predictedPage->validBit == 0) {
                        int freeFrame = findFreeFrame(mainMemory);
                        if (freeFrame == -1) {
                            freeFrame = findVictimPage(predicted, mainMemory);
                        }
                        
                        if (freeFrame != -1) {
                            if(mainMemory[freeFrame]) mainMemory[freeFrame]->validBit = 0;
                            mainMemory[freeFrame] = predictedPage;
                            predictedPage->validBit = 1;
                            predictedPage->lastTimeAccessed = TimeOfAccess++;
                        }
                    }
                }
            }
        } else {
            current->lastTimeAccessed = TimeOfAccess++;
        }
        previousPage = currentPage;
    }

    ptrace.close();

    // النتائج النهائية
    printf("\n========================================\n");
    printf("FINAL RESULTS\n");
    printf("========================================\n");
    printf("Total Page Faults: %d\n", faultCounter);
    printf("Total Accesses:    %d\n", accessCount);
    if (accessCount > 0) {
        printf("Fault Rate:        %.2f%%\n", (float)faultCounter / accessCount * 100);
    }

    // طباعة الأنماط المتعلمة
    printFrequencyTable();

    printf("\nDone.\n");

    return 0;
}