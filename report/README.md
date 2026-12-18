# Build the Project I report

Use pdfLaTeX, BibTeX, Latin Modern and the packages listed in main.tex. Run these commands from the report directory.

```sh
mkdir -p build
pdflatex -interaction=nonstopmode -halt-on-error -output-directory=build main.tex
BIBINPUTS=.: bibtex build/main
pdflatex -interaction=nonstopmode -halt-on-error -output-directory=build main.tex
pdflatex -interaction=nonstopmode -halt-on-error -output-directory=build main.tex
cp build/main.pdf main.pdf
```

The output for submission is `main.pdf`.

## Offline checks

From the project root, activate the project environment and run both test groups.

~~~sh
python -m pytest -q
python -m pytest -q -m slow
~~~

To regenerate the results in Chapter 6, use a fresh output directory. The example uses Bash. Both datasets contain unsupported wildcards, so the map command writes its report and exits with code 3.

~~~bash
set -e
out=$(mktemp -d)
for set in windows/process_creation curated; do
  input="input/sigma_rules/$set"
  prefix="$out/$(basename "$set")"
  python -m sigma2wazuh parse --input "$input" --output "$prefix-parse.json"
  python -m sigma2wazuh analyze --input "$input" --output "$prefix-analyze.json"
  python -m sigma2wazuh map --input "$input" --output "$prefix-map.json" || test "$?" -eq 3
  python -m sigma2wazuh convert --input "$input" \
    --output-xml "$prefix.xml" --output-report "$prefix.json"
done
python scripts/phase9_select_rules.py --source-xml "$out/curated.xml" \
  --source-report "$out/curated.json" --output-xml "$out/selected.xml" \
  --manifest "$out/manifest.json"
sha256sum "$out"/*.xml
~~~

Compare the XML byte for byte. For JSON from the same project path and environment, exclude only the top-level fields `generated_at_utc` and `elapsed_ms`. The lab results come from the archived November events in `docs/evidence/phase9/`. The offline checks neither deploy rules nor send messages.

## Timing measurements on 18 December 2026

Each run started a fresh Python process and wrote to new files. The baseline was the working tree before refactoring, including the Windows log-source check. Wall time includes startup and output writes. The other columns use the converter's `elapsed_ms` field.

| Pair | First version | Baseline (s) | Revised (s) | Baseline (ms, internal) | Revised (ms, internal) |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | Baseline | 4.4178 | 2.0860 | 4290 | 1963 |
| 2 | Revised | 4.4938 | 2.1334 | 4354 | 2003 |
| 3 | Baseline | 4.4023 | 2.1405 | 4292 | 2009 |
| 4 | Revised | 4.4560 | 2.0873 | 4351 | 1960 |
| 5 | Baseline | 4.5019 | 2.0879 | 4388 | 1964 |
| Median | | 4.4560 | 2.0879 | 4351 | 1964 |
