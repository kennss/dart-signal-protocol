/// @file        static_list.dart
/// @description Reproducible extraction for the pinenacl static list (verification
///              design §3): finds every function in pinenacl's tweetnacl.dart,
///              poly1305.dart and tweetnacl_ext.dart, builds the call graph
///              (calls and tear-offs), gives each function its call context
///              from the entry points (secret if any secret entry point reaches
///              it), and extracts the candidate lines: division, shift, branch,
///              typed-array store, general list / int field (boxing), index
///              with a non-counter subscript, comparison and early exit. Each
///              line is then classified by the hand-written rules in
///              static_list_rules.json (first match wins); the run fails while
///              any line has no rule. Writes static_list.csv (every line) and
///              static_list.md (summary, every line to review).
///
///              Usage: dart run tool/verification/static_list.dart
///                       [--src <pinenacl lib/src/tweetnacl dir>]
///                       [--rules <rules.json>] [--out <dir>]
///              Without --src, pinenacl is found through
///              .dart_tool/package_config.json.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-16
/// @lastUpdated 2026-12-16
//////
/// Notes:
///  - Categories: div, shift, branch, store, list, field, index, compare.
///    "compare" is ==, !=, break, a call of the constant-time compare (_vn,
///    _crypto_verify_*), and return inside a loop (an early exit).
///  - Operand classes: secret / public / fixed (design §3.2). A fixed-bound
///    for loop is classified fixed without a rule and only counted.
///  - Verdicts: safe, check (step 2), problem, excluded (not secret ∧ secret),
///    out-of-scope (code dart-signal-protocol and the app never call).
/// @functions
///  - main(): parse arguments, run, write the outputs, exit 1 on unclassified lines
///  - _extractFunctions(): function spans by signature and brace matching
///  - _contexts(): call context of every function from the entry points
///  - _candidates(): candidate lines with their categories
///  - _classify(): first matching rule, or the fixed-loop / public-context defaults
library;

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' show sha256;

const _files = ['tweetnacl.dart', 'poly1305.dart', 'tweetnacl_ext.dart'];

/// Subscript identifiers that are loop counters, offsets or lengths.
const _plainIndexNames = {
  'i', 'j', 'k', 'a', 'n', 'b', 'iter', 'pos', 'moff', 'soff', 'roff', //
  'poff', 'qoff', 'noff', 'ooff', 'aoff', 'boff', 'ioff', 'xoff', 'yoff',
  'hoff', 'cpos', 'mpos', 'macpos', 'smoff', '_leftover', 'pk_offset',
};

final _fixedFor = RegExp(
    r'^for \((?:var |int )?[a-z]+ = -?[0-9a-z_]+(?: [-+] \d+)?; '
    r'[a-z]+ (?:<|<=|>=|>) -?[0-9]+; (?:\+\+|--)?[a-z]+(?:\+\+|--| \+= \d+)?\) \{?$');

class _Fn {
  _Fn(this.file, this.name, this.start, this.end);
  final String file;
  final String name;
  final int start;
  final int end;
  final Set<String> calls = {};
  String get key => '$file:$name';
}

class _Row {
  _Row(this.file, this.line, this.fn, this.category, this.context, this.code);
  final String file;
  final int line;
  final String fn;
  final String category;
  final String context;
  final String code;
  String operand = '';
  String max = '';
  String verdict = '';
  String rule = '';
  String why = '';
}

String _stripComment(String line) => line
    .replaceAll(RegExp(r"'[^']*'"), "''")
    .replaceFirst(RegExp(r'//.*$'), '');

List<_Fn> _extractFunctions(Map<String, List<String>> sources) {
  final sig = RegExp(r'^\s{2}(?:static\s+)?(?:[A-Za-z0-9_<>,?\s]+?)\s+'
      r'([A-Za-z_][A-Za-z0-9_]*)\s*\(');
  final ctor = RegExp(r'^\s{2}([A-Z][A-Za-z0-9_]*)\s*\(');
  final skip = RegExp(r'^\s*(return|if|for|while|final|var|else|throw)\b');
  final out = <_Fn>[];
  sources.forEach((file, lines) {
    for (var i = 0; i < lines.length; i++) {
      final m = sig.firstMatch(lines[i]) ?? ctor.firstMatch(lines[i]);
      if (m == null || skip.hasMatch(lines[i])) continue;
      if (lines[i].contains('=>') && !lines[i].contains('{')) {
        out.add(_Fn(file, m.group(1)!, i + 1, i + 1));
        continue;
      }
      var depth = 0;
      var started = false;
      var j = i;
      for (; j < lines.length; j++) {
        final code = _stripComment(lines[j]);
        for (final ch in code.split('')) {
          if (ch == '{') {
            depth++;
            started = true;
          } else if (ch == '}') {
            depth--;
          }
        }
        if (started && depth == 0) break;
        if (!started && RegExp(r';\s*$').hasMatch(code)) break;
      }
      if (started) {
        out.add(_Fn(file, m.group(1)!, i + 1, j + 1));
        i = j;
      }
    }
  });
  final byName = <String, List<_Fn>>{};
  for (final f in out) {
    byName.putIfAbsent(f.name, () => []).add(f);
  }
  for (final f in out) {
    final body = sources[f.file]!
        .sublist(f.start - 1, f.end)
        .map(_stripComment)
        .join('\n')
        .replaceFirst(RegExp(r'^[^(]*\('), '');
    // Calls and tear-offs (HMAC takes its hash function as a value).
    for (final m in RegExp(r'\b([A-Za-z_][A-Za-z0-9_]*)\b').allMatches(body)) {
      final n = m.group(1)!;
      if (n != f.name && byName.containsKey(n)) f.calls.add(n);
    }
  }
  return out;
}

Map<String, String> _contexts(
    List<_Fn> fns, List<String> secretRoots, List<String> publicRoots) {
  final byKey = {for (final f in fns) f.key: f};
  final byName = <String, List<_Fn>>{};
  for (final f in fns) {
    byName.putIfAbsent(f.name, () => []).add(f);
  }
  _Fn? resolve(_Fn from, String name) =>
      byKey['${from.file}:$name'] ?? byName[name]?.first;
  Set<String> reach(List<String> roots) {
    final seen = <String>{};
    final stack = <_Fn>[];
    for (final r in roots) {
      final f = byName[r];
      if (f == null) throw StateError('entry point not found: $r');
      stack.addAll(f);
    }
    while (stack.isNotEmpty) {
      final f = stack.removeLast();
      if (!seen.add(f.key)) continue;
      for (final c in f.calls) {
        final g = resolve(f, c);
        if (g != null) stack.add(g);
      }
    }
    return seen;
  }

  final secret = reach(secretRoots);
  final public = reach(publicRoots);
  return {
    for (final f in fns)
      f.key: secret.contains(f.key)
          ? 'secret'
          : (public.contains(f.key) ? 'public' : 'unreached'),
  };
}

List<_Row> _candidates(Map<String, List<String>> sources, List<_Fn> fns,
    Map<String, String> context) {
  final rows = <_Row>[];
  final cats = <String, RegExp>{
    'div': RegExp(r'~/|(?<![/*])%(?!=)|(?<![/*])/(?![/*=])'),
    'shift': RegExp(r'>>>?|<<'),
    'branch': RegExp(r'\bif\s*\(|\?[^?.:]+:|\bwhile\s*\(|\bfor\s*\('),
    'store': RegExp(
        r'\b[A-Za-z_][A-Za-z0-9_]*\s*\[[^\]]+\]\s*(?:[-+*|&^]|<<|>>)?=(?!=)'),
    'list': RegExp(
        r'List<int>|List\.filled|List\.generate|\.add\(|<int>\[|(?:^|[(=,])\s*\[[^\]]*[A-Za-z_]'),
  };
  final compare = RegExp(
      r'==|!=|\bbreak\b|\b_vn\(|_crypto_verify_\d+\(|\bcrypto_verify_\d+\(');
  final subscript = RegExp(r'[A-Za-z0-9_\])]\s*\[([^\[\]]+)\]');
  for (final f in fns) {
    final lines = sources[f.file]!;
    final loopDepths = <int>[];
    var depth = 0;
    // The signature is not a candidate: a multi-line function starts after
    // the line with its opening brace, an arrow function at its "=>".
    var bodyStart = f.start;
    if (f.end > f.start) {
      while (!_stripComment(lines[bodyStart - 1]).contains('{')) {
        bodyStart++;
      }
      bodyStart++;
      depth = 1;
    }
    for (var ln = bodyStart; ln <= f.end; ln++) {
      final raw = lines[ln - 1];
      final full = _stripComment(raw);
      final code = f.end == f.start && full.contains('=>')
          ? full.substring(full.indexOf('=>') + 2)
          : full;
      final trimmed = raw.trim();
      if (code.trim().isEmpty || trimmed.startsWith('///')) {
        continue;
      }
      void add(String cat) =>
          rows.add(_Row(f.file, ln, f.name, cat, context[f.key]!, trimmed));
      cats.forEach((cat, re) {
        if (re.hasMatch(code)) add(cat);
      });
      final inLoop = loopDepths.isNotEmpty;
      if (compare.hasMatch(code) ||
          (inLoop && RegExp(r'\breturn\b').hasMatch(code))) {
        add('compare');
      }
      for (final m in subscript.allMatches(code)) {
        final names = RegExp(r'[A-Za-z_][A-Za-z0-9_]*')
            .allMatches(m.group(1)!)
            .map((x) => x.group(0)!)
            .where((n) => !_plainIndexNames.contains(n));
        if (names.isNotEmpty) {
          add('index');
          break;
        }
      }
      final opens = '{'.allMatches(code).length;
      final closes = '}'.allMatches(code).length;
      if (RegExp(r'\b(for|while)\s*\(').hasMatch(code) && opens > closes) {
        loopDepths.add(depth + 1);
      }
      depth += opens - closes;
      while (loopDepths.isNotEmpty && depth < loopDepths.last) {
        loopDepths.removeLast();
      }
    }
  }
  // Class fields outside any function (boxing candidates when int).
  sources.forEach((file, lines) {
    final spans = fns.where((f) => f.file == file).toList();
    for (var ln = 1; ln <= lines.length; ln++) {
      if (spans.any((f) => ln >= f.start && ln <= f.end)) continue;
      final raw = lines[ln - 1];
      if (RegExp(
              r'^\s{2}(?:late\s+)?(?:final\s+)?(?:int|List<int>)\s+_?[A-Za-z0-9_]+')
          .hasMatch(raw)) {
        rows.add(_Row(file, ln, '(field)', 'field', 'secret', raw.trim()));
      }
    }
  });
  return rows;
}

bool _matches(dynamic want, String value) {
  if (want == null) return true;
  if (want is String) return want == value;
  return (want as List).cast<String>().contains(value);
}

void _classify(List<_Row> rows, List<Map<String, dynamic>> rules) {
  for (final r in rows) {
    for (final rule in rules) {
      if (!_matches(rule['file'], r.file) ||
          !_matches(rule['fn'], r.fn) ||
          !_matches(rule['cat'], r.category) ||
          !_matches(rule['context'], r.context)) {
        continue;
      }
      final code = rule['code'] as String?;
      if (code != null && !RegExp(code).hasMatch(r.code)) continue;
      r
        ..rule = rule['id'] as String
        ..operand = rule['operand'] as String
        ..max = (rule['max'] as String?) ?? ''
        ..verdict = rule['verdict'] as String
        ..why = rule['why'] as String;
      break;
    }
    if (r.rule.isNotEmpty) continue;
    if (r.category == 'branch' && _fixedFor.hasMatch(r.code)) {
      r
        ..rule = 'fixed-loop'
        ..operand = 'fixed'
        ..verdict = 'excluded'
        ..why = 'for loop with constant bounds';
    } else if (r.context == 'public') {
      r
        ..rule = 'public-context'
        ..operand = 'public'
        ..verdict = 'excluded'
        ..why = 'reached only from public entry points (signature '
            'verification, public-key conversion)';
    } else if (r.context == 'unreached') {
      r
        ..rule = 'unreached'
        ..operand = 'fixed'
        ..verdict = 'out-of-scope'
        ..why = 'no entry point reaches this function';
    }
  }
}

String _csv(String s) => '"${s.replaceAll('"', '""')}"';

/// A Markdown table cell: pipes escaped, so formulas like |x| stay in one cell.
String _cell(String s) => s.replaceAll('|', r'\|');

Future<String> _defaultSource() async {
  final config =
      jsonDecode(await File('.dart_tool/package_config.json').readAsString())
          as Map<String, dynamic>;
  final pkg = (config['packages'] as List)
      .cast<Map<String, dynamic>>()
      .firstWhere((p) => p['name'] == 'pinenacl');
  final root = Uri.parse(pkg['rootUri'] as String);
  final base = root.isAbsolute
      ? root
      : Uri.file('${Directory.current.path}/.dart_tool/').resolveUri(root);
  return '${base.toFilePath()}/lib/src/tweetnacl';
}

Future<void> main(List<String> args) async {
  String? arg(String name) {
    final i = args.indexOf(name);
    return i >= 0 && i + 1 < args.length ? args[i + 1] : null;
  }

  final srcDir = arg('--src') ?? await _defaultSource();
  final rulesPath =
      arg('--rules') ?? 'tool/verification/static_list_rules.json';
  final outDir = arg('--out') ?? 'build/static_list';
  final rulesDoc =
      jsonDecode(await File(rulesPath).readAsString()) as Map<String, dynamic>;
  final sources = <String, List<String>>{};
  final digests = <String, String>{};
  for (final f in _files) {
    final bytes = await File('$srcDir/$f').readAsBytes();
    sources[f] = utf8.decode(bytes).split('\n');
    digests[f] = sha256.convert(bytes).toString();
  }
  final fns = _extractFunctions(sources);
  final roots = rulesDoc['entryPoints'] as Map<String, dynamic>;
  final context = _contexts(fns, (roots['secret'] as List).cast<String>(),
      (roots['public'] as List).cast<String>());
  final rows = _candidates(sources, fns, context);
  _classify(rows, (rulesDoc['rules'] as List).cast<Map<String, dynamic>>());

  final unclassified = rows.where((r) => r.rule.isEmpty).toList();
  if (unclassified.isNotEmpty) {
    stderr.writeln('${unclassified.length} lines have no rule:');
    for (final r in unclassified) {
      stderr.writeln(
          '  ${r.file}:${r.line} ${r.fn} [${r.category}/${r.context}] ${r.code}');
    }
    exitCode = 1;
    return;
  }

  await Directory(outDir).create(recursive: true);
  final csv = StringBuffer(
      'file,line,function,category,context,operand,max,verdict,rule,code\n');
  for (final r in rows) {
    csv.writeln([
      r.file, '${r.line}', r.fn, r.category, r.context, r.operand, //
      _csv(r.max), r.verdict, r.rule, _csv(r.code),
    ].join(','));
  }
  await File('$outDir/static_list.csv').writeAsString(csv.toString());

  final md = StringBuffer()
    ..writeln('# pinenacl static list')
    ..writeln()
    ..writeln('Generated by tool/verification/static_list.dart from:')
    ..writeln();
  for (final f in _files) {
    md.writeln('- `$f` (${sources[f]!.length} lines) sha256 `${digests[f]}`');
  }
  md
    ..writeln()
    ..writeln('${fns.length} functions; ${rows.length} candidate lines.')
    ..writeln()
    ..writeln('| context | operand | verdict | lines |')
    ..writeln('|---|---|---|---|');
  final tally = <String, int>{};
  for (final r in rows) {
    final k = '${r.context}|${r.operand}|${r.verdict}';
    tally[k] = (tally[k] ?? 0) + 1;
  }
  final keys = tally.keys.toList()..sort();
  for (final k in keys) {
    md.writeln('| ${k.split('|').join(' | ')} | ${tally[k]} |');
  }
  md
    ..writeln()
    ..writeln('## Lines to review (secret context and secret operand), by rule')
    ..writeln()
    ..writeln(
        '| rule | category | function | lines | max (stores) | verdict | why |')
    ..writeln('|---|---|---|---|---|---|---|');
  final groups = <String, List<_Row>>{};
  for (final r
      in rows.where((r) => r.context == 'secret' && r.operand == 'secret')) {
    groups.putIfAbsent('${r.rule}|${r.category}', () => []).add(r);
  }
  for (final e in groups.entries) {
    final rs = e.value;
    final fnsIn = rs.map((r) => r.fn).toSet().join(', ');
    final where = rs.map((r) => '${r.file.replaceAll('.dart', '')}:${r.line}');
    final shown = where.length > 6
        ? '${where.take(6).join(' ')} … (${where.length})'
        : where.join(' ');
    md.writeln('| ${rs.first.rule} | ${rs.first.category} | $fnsIn | $shown | '
        '${_cell(rs.first.max)} | **${rs.first.verdict}** | ${_cell(rs.first.why)} |');
  }
  md
    ..writeln()
    ..writeln('## Every line judged check or problem')
    ..writeln()
    ..writeln('| line | function | category | context | verdict | code |')
    ..writeln('|---|---|---|---|---|---|');
  for (final r
      in rows.where((r) => r.verdict == 'check' || r.verdict == 'problem')) {
    md.writeln('| ${r.file}:${r.line} | ${r.fn} | ${r.category} | '
        '${r.context} | **${r.verdict}** | `${_cell(r.code)}` |');
  }
  await File('$outDir/static_list.md').writeAsString(md.toString());
  stdout
      .writeln('${rows.length} lines classified; wrote $outDir/static_list.csv '
          'and $outDir/static_list.md');
}
