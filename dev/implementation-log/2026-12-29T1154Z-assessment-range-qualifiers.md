# fix(merge): distinguish range bounds from warnings about other versions

## What was done

Checked the sentence changes against the design sample. Among 50 additional release and CVE pairs, eight concerned a wrapped Tomcat warning and 42 came from five false matches.

## Decisions

A prior-to bound or a clause explicitly excluding earlier releases cannot introduce a warning about possible impact. Preserve genuine warnings in the same sentence and leave the separate assessment pattern intact.

## Quality checks

TestVersionStatement reproduced the five false matches before the fix and passed afterward. The controls include a wrapped end-of-life warning, prior releases and a warning containing a version bound.
