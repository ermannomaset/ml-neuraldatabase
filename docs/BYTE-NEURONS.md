# Byte neurons: how the files became four times smaller

The first version of ML Database (format v1, not in this repository) had 256 output neurons that each
returned one bit. Its files were 84 to 134 times larger than the data. This is the story of the
change that brought them to 21 to 33 times, with what it cost and what did not work.

Tags: **[cpp]** measured with the C++ program, **[model]** measured with the JavaScript models in
`tools/model/`, **[reviewer]** measured by a reviewer with a model of their own that is not in this
repository, **[estimate]** reasoned only.

## The idea

A neuron adds up 32 weights and, in v1, kept only the sign of the sum: one bit. The sum itself had
about 13 bits of range; the rest was thrown away. A 32-byte cell needed 512 to 1 024 bytes of
weights for that reason alone.

So let a neuron store a **number**. Its sum is read by the band it falls in: 256 bands of width 128,
one byte. 32 neurons with 16-bit weights replace 256 neurons with 8-bit weights, and a weight row
shrinks from 256 bytes to 64. Input code, encryption, structure and commit procedure stay as they are.

Training stays a rule of error correction, cell by cell: *if a sum is outside its band, add to all
32 weights of the cell the one step that brings it back.* That is the delta rule of Widrow and Hoff
(1960) with a dead zone; numerical analysts know the same iteration as Kaczmarz's method. The
exact rule is in [FORMAT.md](FORMAT.md) 2.4.

It came from asking what connects v1, which spent 16 to 32 bits of weight per stored bit, with the
theoretical optimum of 1 bit, which a solved system of XOR equations reaches. The parameter
between them is *how many bits are read from one neuron's sum*.

## Testing it before building it

Five independent readers attacked the idea first. They confirmed the core and corrected three
claims: small changes would not always be cheaper to train; the commit procedure needed one more
condition; and the proof that training ends covers only an idealised rule. Then two gates:

**Gate A**, a model with the real keyed codes at full size (`tools/model/gate.js`) [model]:

| Condition | Limit | Measured |
|---|---|---|
| largest network, three keys: examinations per cell | 35 | 25.4 to 25.5, every cell exact |
| the same: largest weight at any moment | 35 % of the range | 32 to 33 % |
| the largest incremental change: examinations per cell | 60 | 34, every cell exact |
| every cell overwritten 8 times: largest weight | 50 % | 25 % |
| networks of 64 to 512 rows, 40 keys each | no failure | none |

**Gate B**, only the network code in C++, against a literal copy of the rule and timed against v1
[cpp]. At the largest size with 12 threads, training from zero took 0.62 to 0.67 of v1's time (limit
0.75) and training one changed cell 1.4 to 1.6 times (limit 2). On a single thread a changed cell
takes 2.2 to 2.3 times as long.

## What came out [cpp]

Both programs run in turns on the same laptop, two rounds:

| | v1 | v2 |
|---|---|---|
| File, 10 000 entities | 67.1 MB | 16.8 MB |
| Load 10 000 entities | 1.12 to 1.17 s | 0.65 to 0.72 s |
| Change one value, 10 000 entities | 0.36 to 0.38 s | 0.20 s |
| Change one value, 40 000 entities | 1.3 to 1.4 s | 0.9 to 1.1 s |
| Look up one value, 10 000 entities | 6.0 to 6.5 µs | 4.0 µs |

The forecast for the largest archives was wrong in a pleasant way: a small change does train longer
there, but reading, checking and saving a quarter of the bytes gains more than that.

## What it cost

1. **No redundancy.** v1 could read most cells with one of their 32 weight rows missing. Now every
   row is necessary: with one missing, no cell is readable [cpp]. No guarantee depends on it, but the
   memory is no longer "redundantly distributed".
2. **Every change is global.** One new cell makes nearly every other cell need a correction. Today's
   rule touches 84 to 92 % of all weights for one insertion; v1 touched about 1 % [cpp, reviewer].
3. **Less room before failure.** v1 could store 1.5 cells per weight row, three times the operating
   limit. Now one cell per row is a wall: more cells would be more equations than unknowns.
4. **It looks more like algebra.** What is trained is a sparse linear system, and a direct solver
   would also find valid weights [reviewer]. What still separates it from a solved code is that a
   correction that sees one cell brings all of them nearer on the whole: the mean error falls from
   pass to pass. Over XOR nothing decreases.

## What did not work

* **Weights that wrap around** instead of saturating: training can fail to converge once they do
  [reviewer].
* **Narrower bands**, to store more bits per neuron with the same weights: a band cannot be much
  narrower than the 32 inputs of a cell. Bands of 16 already fail at the operating load [reviewer].
* **More bits in wider weights** (16 bits in 24, 26 in 32): files up to 37 % smaller, but a change
  becomes as dear as in v1 or dearer [reviewer].
* **2 bits per neuron**, to keep changes local: half the gain, and a change still disturbs a third to a
  half of all cells [model, reviewer].
* **Symmetric sweeps and momentum**: more passes, or saturation [reviewer].
* **XOR equations solved by elimination**: four times smaller again, but nothing is trained. Not this
  project.

One small thing helped a lot: overshooting. A correction from far away goes one and a half times as
far as needed. That halves the number of passes, from 52 to 26 at the operating load [model].

## What is left

The network is no longer the main cost. A cell of 32 bytes takes 128 to 256 bytes of weights; a fact
takes about five times its own size in cells, for tags, names and the directory that makes
"does this exist?" answerable. Network sizes that are not powers of two, a dictionary of attribute
names and compressed weights together might bring the files to about 12 times the data
[estimate]. They would still be several times larger than their content, whatever the network does.
