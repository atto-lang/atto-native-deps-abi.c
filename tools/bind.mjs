// Generate adapters only for explicitly selected declarations. Let the C
// compiler resolve typedefs, includes and conditionals for the actual target.
const [pkg, header, ...names] = process.argv.slice(2);
const id = s => typeof s === 'string' && /^[a-z][a-z_0-9]{0,62}$/.test(s);
if (!id(pkg) || !/^[A-Za-z0-9_][A-Za-z0-9_.-]*\.h$/.test(header) ||
    names.length < 1 || names.length > 256 || !names.every(id) ||
    new Set(names).size !== names.length || names.some(s => s.startsWith('atto_'))) {
  console.error('usage: node tools/bind.mjs PACKAGE HEADER.h FUNCTION ...');
  process.exit(2);
}
const out = [
  '#include "atto/native/abi.h"',
  '#include "'+header+'"',
  'typedef int64_t (*atto_raw_fn)(int64_t, int64_t);',
];
for (const name of names) {
  out.push('#ifdef '+name, '#error "cannot bind a macro"', '#endif',
    '_Static_assert(_Generic(&'+name+', atto_raw_fn: 1, default: 0), "unsupported type for '+name+'");',
    'static int32_t atto_wrap_'+name+'(int64_t a, int64_t b, int64_t *out) {',
    '    *out = ('+name+')(a, b);', '    return 0;', '}');
}
out.push('static const atto_export_v1 atto_exports[] = {');
for (const name of names)
  out.push('    {"'+name+'", ATTO_DEP_I64_I64_TO_I64, 0, atto_wrap_'+name+'},');
out.push('};','static const atto_module_v1 atto_descriptor = {',
  '    ATTO_DEP_MAJOR, ATTO_DEP_MINOR, sizeof(atto_module_v1), '+names.length+',',
  '    "'+pkg+'", atto_exports','};',
  'const atto_module_v1 *atto_dep_query_v1(void) { return &atto_descriptor; }');
console.log(out.join('\n'));
