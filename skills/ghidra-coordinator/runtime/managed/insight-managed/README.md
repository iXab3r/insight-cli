# First-party managed metadata capability

This internal helper is not a standalone application or a separately installed tool.
It runs under an existing private .NET 10 runtime. dnlib 4.5.0 is packaged with its full
MIT license, exact NuGet URL/SHA and locked dependency metadata. Original library source:
https://github.com/0xd4d/dnlib/tree/v4.5.0

The maintainer Cake task `BuildManagedHelper` (`--output`, optional `--dotnet`) builds with
SDK 10.0.303 from a temporary directory with locked restore and canonical source paths and
records source/binary hashes of all four shipped artifacts. Consumers require no SDK/compiler. PDB loading is disabled; target assemblies
are parsed as metadata and are never loaded for execution. Comparisons use static
structure, not semantic equivalence, and retain tokens scoped to each exact input.

Method selection supports a case-insensitive short managed-name substring, independent of
namespace, declaring type and signature. The existing full-name filter remains case-sensitive.
Both filters apply before pagination; an overview/type query rejects a method-name filter.
