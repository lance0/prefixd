### Fixed

- Every dashboard CSV export now has each cell in quotes and also keeps cells as
  text that start with a tab, a line break or a full-width `＝`, `＋`, `－` or `＠`,
  or that have a formula after a semicolon or a line break. A script that splits
  the lines at commas instead of reading CSV has to be changed.
