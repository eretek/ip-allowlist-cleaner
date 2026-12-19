/*! Eretek IT Admin Tools #104 — IP Allowlist Cleaner */
ERT.def('104', {
	run: function (v, c) {
		var I = ERT.ip, B = BigInt, text = String(v.list || '').replace(/\r\n?/g, '\n');
		var tokens = [], bad = [], fixes = [], dups = 0, seen = {};
		text.split('\n').forEach(function (line, li) {
			line = line.replace(/(#|\/\/).*$/, '').trim(); if (!line) { return; }
			// "a - b" aralıklarını tek belirteç yap; sonra virgül/noktalı virgül/boşlukla böl
			line.replace(/\s*-\s*/g, '-').split(/[\s,;]+/).forEach(function (tk) {
				tk = tk.replace(/^["'\[]+|["'\],]+$/g, ''); if (!tk) { return; }
				tokens.push({ s: tk, line: li + 1 });
			});
		});
		if (tokens.length > 20000) { throw c.fe('list', 'lines', { n: 20000, m: tokens.length }); }
		var items = [];
		tokens.forEach(function (t) {
			var s = t.s, r, sh = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$/.exec(s);
			if (sh) { s = sh[1] + sh[2] + '-' + sh[1] + sh[3]; }
			var rm = /^([0-9a-f:.]+)-([0-9a-f:.]+)$/i.exec(s);
			if (rm && rm[1].indexOf('.') !== -1 === (rm[2].indexOf('.') !== -1)) {
				var a = I.parse(rm[1]), b = I.parse(rm[2]);
				if (!a || !b || a.fam !== b.fam || a.v > b.v) { bad.push([t.line, s, c.t('badRange')]); return; }
				r = { fam: a.fam, s: a.v, e: b.v };
			} else {
				var n = I.parseCidr(s);
				if (n.err) { bad.push([t.line, s, c.t('badAddr')]); return; }
				if (n.addr !== n.net) { fixes.push([t.line, s, I.str(n)]); }
				r = { fam: n.fam, s: n.net, e: n.last };
			}
			var key = r.fam + ':' + r.s + '-' + r.e;
			if (seen[key]) { dups++; return; } seen[key] = 1;
			r.src = s; items.push(r);
		});
		if (!items.length) { throw c.fe('list', 'empty'); }
		// İçerilen girdiler (başka bir girdinin tamamen içinde kalanlar)
		var contained = 0;
		items.forEach(function (x, i) { if (items.some(function (y, j) { return j !== i && y.fam === x.fam && y.s <= x.s && y.e >= x.e && (y.s !== x.s || y.e !== x.e); })) { contained++; } });
		var cidrs = [];
		[4, 6].forEach(function (f) {
			var r = items.filter(function (x) { return x.fam === f; }).map(function (x) { return [x.s, x.e]; }).sort(function (a, b) { return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0; });
			var m = [];
			r.forEach(function (x) { var t = m[m.length - 1]; if (t && x[0] <= t[1] + B(1)) { if (x[1] > t[1]) { t[1] = x[1]; } } else { m.push([x[0], x[1]]); } });
			m.forEach(function (x) { cidrs = cidrs.concat(I.rangeToCidrs(f, x[0], x[1])); });
		});
		var total4 = B(0), total6 = B(0), msgs = [], wide = [], priv = 0;
		cidrs.forEach(function (x) {
			var size = B(1) << B(I.bits(x.fam) - x.len); if (x.fam === 4) { total4 += size; } else { total6 += size; }
			if (x.len === 0) { msgs.push(['err', c.t('all', { c: I.str(x) })]); }
			else if ((x.fam === 4 && x.len < 16) || (x.fam === 6 && x.len < 32)) { wide.push(I.str(x)); }
			var p = x.fam === 4 ? ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8'] : ['fc00::/7', 'fe80::/10', '::1/128'];
			if (p.some(function (q) { var n = I.parseCidr(q); return n.fam === x.fam && x.net >= n.net && x.net <= n.last; })) { priv++; }
		});
		if (wide.length) { msgs.push(['warn', c.t('wide', { l: wide.join(', ') })]); }
		if (priv && v.pub) { msgs.push(['warn', c.t('priv', { n: priv })]); }
		var fmt = v.fmt || 'plain', host = function (x) { return x.len === I.bits(x.fam); };
		var addr = function (x) { return I.fmt(x.fam, x.net); };
		var out = cidrs.map(function (x) {
			switch (fmt) {
				case 'cidr': return I.str(x);
				case 'cisco': return x.fam === 4 ? (host(x) ? ' network-object host ' + addr(x) : ' network-object ' + addr(x) + ' ' + I.lenMask4(x.len)) : (host(x) ? ' network-object host ' + addr(x) : ' network-object ' + I.str(x));
				case 'nginx': return 'allow ' + I.str(x) + ';';
				case 'apache': return 'Require ip ' + I.str(x);
				case 'iptables': return (x.fam === 4 ? 'iptables' : 'ip6tables') + ' -A INPUT -s ' + I.str(x) + ' -j ACCEPT';
				case 'ipset': return 'add ' + (x.fam === 4 ? 'allow4 ' : 'allow6 ') + I.str(x);
				default: return host(x) ? addr(x) : I.str(x);
			}
		});
		if (fmt === 'cisco') { out.unshift('object-group network ERT-ALLOW'); }
		if (fmt === 'nginx') { out.push('deny all;'); }
		if (fmt === 'ipset') { out.unshift('create allow4 hash:net family inet', 'create allow6 hash:net family inet6'); }
		var raw = tokens.length;
		msgs.unshift(['ok', c.t('sum', { i: raw, o: cidrs.length })]);
		if (dups) { msgs.push(['info', c.t('dups', { n: dups })]); }
		if (contained) { msgs.push(['info', c.t('cont', { n: contained })]); }
		if (fixes.length) { msgs.push(['warn', c.t('fixes', { n: fixes.length })]); }
		if (bad.length) { msgs.push(['err', c.t('bad', { n: bad.length })]); }
		var tables = [];
		if (bad.length || fixes.length) {
			tables.push({ h: c.t('h_issues'), cols: [c.t('c_line'), c.t('c_in'), c.t('c_note')], rows: bad.concat(fixes.map(function (f) { return [f[0], f[1], c.t('fixed', { c: f[2] })]; })), cls: bad.map(function () { return 'err'; }).concat(fixes.map(function () { return 'warn'; })) });
		}
		var kv = [[c.t('k_in'), raw], [c.t('k_valid'), items.length], [c.t('k_out'), cidrs.length], [c.t('k_v4'), total4.toLocaleString(c.loc)]];
		if (total6 > B(0)) { kv.push([c.t('k_v6'), total6 > B(1e15) ? '2^' + (total6.toString(2).length - 1) : total6.toLocaleString(c.loc)]); }
		return { big: c.t('big', { i: raw, o: cidrs.length }), kv: kv, msgs: msgs, tables: tables, pre: { h: c.t('h_out'), text: out.join('\n') }, x: { copy: out.join('\n') },
			v: { out: cidrs.map(I.str), bad: bad.length, dups: dups, contained: contained, fixed: fixes.length } };
	}
});
