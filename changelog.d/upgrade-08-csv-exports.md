### Upgrade notes

- **[Update scripts that parse dashboard CSV exports by splitting on
  commas](../docs/how-to/upgrading.md#dashboard-csv-exports).** Every dashboard
  CSV export now quotes every cell and prefixes formula-like cells (including
  leading tabs, line breaks, full-width `＝`, `＋`, `－`, `＠`, or formulas
  after semicolons or line breaks) so spreadsheets keep them as text. Use a real
  CSV parser.
