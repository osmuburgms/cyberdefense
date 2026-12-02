export PATH := $(HOME)/.local/bin:$(HOME)/.TinyTeX/bin/x86_64-linux:$(HOME)/.local/texenv/bin:$(PATH)

MAIN := CyberDefenseAI_TestPlan.tex
PDF := $(MAIN:.tex=.pdf)
BUILD := .build
LATEXMK ?= latexmk

.PHONY: all clean

all:
	$(LATEXMK) -xelatex -halt-on-error -interaction=nonstopmode -file-line-error -outdir=$(BUILD) $(MAIN)
	@cmp -s $(BUILD)/$(PDF) $(PDF) || cp $(BUILD)/$(PDF) $(PDF)

clean:
	$(LATEXMK) -c -outdir=$(BUILD) $(MAIN)
