export PATH := $(HOME)/.local/bin:$(HOME)/.TinyTeX/bin/x86_64-linux:$(HOME)/.local/texenv/bin:$(PATH)

MAIN := Portafolio.tex
PDF := $(MAIN:.tex=.pdf)
BUILD := .build
LATEXMK ?= latexmk
CYBERDEFENSE_SVG := ../recursos/CyberDefense_despues_diagrama.svg
CYBERDEFENSE_PDF := $(BUILD)/CyberDefense_despues_diagrama.pdf

.PHONY: all clean

all: $(CYBERDEFENSE_PDF)
	$(LATEXMK) -xelatex -halt-on-error -interaction=nonstopmode -file-line-error -outdir=$(BUILD) $(MAIN)
	@cmp -s $(BUILD)/$(PDF) $(PDF) || cp $(BUILD)/$(PDF) $(PDF)

$(CYBERDEFENSE_PDF): $(CYBERDEFENSE_SVG)
	mkdir -p $(BUILD)
	rsvg-convert -f pdf -o $@ $<

clean:
	$(LATEXMK) -c -outdir=$(BUILD) $(MAIN)
