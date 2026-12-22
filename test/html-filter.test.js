// The HTML that renderString lets through (src/html-filter.js). The property that keeps it safe is its form: whatever
// comes in, only allowed tags come out, balanced, with quoted attributes. The random test checks that form; the same
// inputs were checked in Chromium when this was written (78,000, as the content of a div, a table cell, and a list
// item: no other element or attribute, no other URL scheme, nothing outside the wrapper, the same when parsed again).
import { test, describe, after } from 'node:test';
import assert from 'node:assert/strict';
import { filterHtml, htmlOption, USER_HTML } from '../src/html-filter.js';
import { createTemplates, USER_HTML as exported } from '../src/templates.js';

const user = htmlOption(undefined, 'test');
const clean = (s, option) => filterHtml(s, option ? htmlOption(option, 'test') : user);

describe('[html-filter]', () => {
  test('what authors write comes through', () => {
    for (const s of [
      '<h1>Title</h1><p>a <b>b</b> <em>c</em><br>d &eacute; &amp; e</p>',
      '<ul><li>a</li><li>b<ol start="3"><li>c</li></ol></li></ul>',
      '<table><caption>t</caption><thead><tr><th scope="col">h</th></tr></thead><tbody><tr><td colspan="2">x<table><tr><td>y</td></tr></table></td></tr></tbody></table>',
      '<a href="https://a.test/?a=1&amp;b=2#c" title="t">x</a><a href="/p">y</a><a href="mailto:a@b.test">m</a><a href="tel:+82">t</a>',
      '<img src="/a.png" alt="a &quot;b&quot;" width="10" height="20" loading="lazy">',
      '<dl><dt>a</dt><dd>b</dd></dl><details open=""><summary>s</summary>x</details>',
    ]) assert.equal(clean(s), s);
    // end tags left out, as HTML allows; case; unquoted values
    assert.equal(clean('<P>a<P>b<UL><LI>c<LI>d</UL><IMG SRC=x.png ALT=y>'), '<p>a</p><p>b</p><ul><li>c</li><li>d</li></ul><img src="x.png" alt="y">');
    assert.equal(clean('<table><tr><td>1<td>2<tr><td>3</table>'), '<table><tr><td>1</td><td>2</td></tr><tr><td>3</td></tr></table>');
  });

  test('scripts, handlers, styles, and other elements do not', () => {
    for (const [s, want] of [
      ['a<script>alert(1)</script>b', 'ab'], ['a<SCRIPT x="</script>">alert(1)</script >b', 'ab'], ['a<script>', 'a'], ['<style>p{}</style>x', 'x'],
      ['<p onclick="x" style="y" id="z" data-a="b" class="c">t</p>', '<p>t</p>'], ['<img src=x onerror=alert(1)>', '<img src="x">'], ['<img/src=x/onerror=alert(1)>', '<img src="x/onerror=alert(1)">'],
      ['<svg><a href="javascript:1"><p>x</p></svg>y', 'y'], ['<math><mtext><img src=x></math>y', 'y'], ['<iframe src="//x">a</iframe>b', 'b'], ['<form action="//x"><input name="p">q</form>', 'q'],
      ['<x-y onclick=1>t</x-y>', 't'], ['<title>a</title>b<textarea><p></textarea>c', 'bc'], ['<noscript><p title="</noscript><img src=x onerror=1>">', '<img src="x">&quot;&gt;'],
      ['<!-- <p>x --><b>y</b>', '<b>y</b>'], ['<!--><b>y</b>', '<b>y</b>'], ['a<!-- b', 'a'], ['<?x <b> ?>y', ' ?&gt;y'], ['1 < 2 <3 << 4', '1 &lt; 2 &lt;3 &lt;&lt; 4'], ['<b', ''], ['<b title="x', ''], ['<b\0>x', 'x'],
    ]) assert.equal(clean(s), want, s);
  });

  test('URLs: http, https, mailto, tel, or relative; an image\'s only http and https', () => {
    for (const u of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'java\tscript:alert(1)', 'java&#10;script:alert(1)', '&#106;avascript:alert(1)', '&#x6A;avascript&#58;alert(1)', '&#0000106avascript:alert(1)', ' \x01javascript:alert(1)', '\u00a0javascript:alert(1)', 'data:text/html,x', 'vbscript:x', 'blob:x', 'file:///x', 'java\0script:x', 'x\x02y']) {
      assert.equal(clean(`<a href="${u}">k</a>`), '<a>k</a>', JSON.stringify(u));
      assert.equal(clean(`<img src="${u}">`), '<img>', JSON.stringify(u));
    }
    // a reference this does not decode is written as the characters it is made of, so a browser does not either
    assert.equal(clean('<a href="javascript&colon;alert(1)">k</a>'), '<a href="javascript&amp;colon;alert(1)">k</a>');
    assert.equal(clean('<img src="mailto:a@b">'), '<img>');
    assert.equal(clean('<a href="/a?b=1&copy=2&amp;c=\'&quot;">k</a>'), '<a href="/a?b=1&amp;copy=2&amp;c=\'&quot;">k</a>');
    assert.equal(clean('<a href="/a" href="javascript:1">k</a>'), '<a href="/a">k</a>');
    assert.equal(clean('<a href="a:b/c">k</a><a href="./a:b">k</a><a href="?x=a:b">k</a>'), '<a>k</a><a href="./a:b">k</a><a href="?x=a:b">k</a>');
  });

  test('nothing leaves the element the result is put in', () => {
    for (const [s, want] of [
      ['</div></div>x</p></body></html>', 'x'], ['</td><td>x</td></tr>', 'x'], ['<li>x</li></ul>', 'x'], ['<tr><td>x', 'x'], ['<dd>x</dd>', 'x'], ['<div>x', '<div>x</div>'],
      ['<table><tr><td></table></td>x', '<table><tr><td></td></tr></table>x'], ['<ul><li><table><tr><li>x', '<ul><li><table><tr><td>x</td></tr></table></li></ul>'],
      ['<table><tr><td></li></ul></div>x</td></tr></table>', '<table><tr><td>x</td></tr></table>'], ['<table>a<b>c</b><tr>d</tr></table>', '<table><tr><td>a<b>c</b></td></tr><tr><td>d</td></tr></table>'],
    ]) assert.equal(clean(s), want, s);
    assert.ok(clean('<div>'.repeat(5000)).length < 100 * 12, 'nesting is bounded');
  });

  test('what the audit of this filter found', () => {
    // file: URLs in Chromium on Windows
    assert.equal(clean('<a href="\\\\e.test\\s?a=\\|">k</a><img src="&#92;&#92;e.test/x"><a href="C|/x">k</a>'), '<a href="//e.test/s?a=\\|">k</a><img src="//e.test/x"><a href="C%7C/x">k</a>');
    // references as browsers read them in attributes
    for (const [url, want] of [['/s?x=1&lt=5&gt=2', '/s?x=1&amp;lt=5&amp;gt=2'], ['/s?x=1&amplitude=5', '/s?x=1&amp;amplitude=5'], ['/x&#128;', '/x\u20ac'], ['/x?a&amp', '/x?a&amp;'], ['/&#0000000000120;', '/x'], ['/&Lt;&apos', '/&amp;Lt;&amp;apos']]) assert.equal(clean(`<a href="${url}">k</a>`), `<a href="${want}">k</a>`);
    // "/>" ends svg and math, unless it is part of a value
    for (const [s, want] of [['a<svg width="1"/>b', 'ab'], ['a<math />b', 'ab'], ['<svg><circle/><svg/></svg>rest', 'rest'], ['a<svg width=1/>b</svg>c', 'ac'], ['a<select/>b</select>c', 'ac']]) assert.equal(clean(s), want, s);
    // tables with tags left out, or text outside a cell
    for (const [s, want] of [
      ['<table><td>x</td></table>', '<table><tr><td>x</td></tr></table>'], ['<table><tbody><th>x<td>y</table>', '<table><tbody><tr><th>x</th><td>y</td></tr></tbody></table>'],
      ['<table><b>hi</b></table>', '<table><tr><td><b>hi</b></td></tr></table>'], ['<table><tr><td><ul><li>a</td><td>b</td></tr></table>c', '<table><tr><td><ul><li>a</li></ul></td><td>b</td></tr></table>c'],
    ]) assert.equal(clean(s), want, s);
    assert.equal(clean('<table><tbody><tr><td>x</td></tr></tbody></table>', { tags: { table: [], tr: [], td: [] } }), '<table><tr><td>x</td></tr></table>');
    assert.throws(() => htmlOption({ tags: { table: [], td: [] } }, 'test'), /table needs tr and td/);
    assert.equal(clean('<img width="100%" height="10px"><img width="a" height="-1">'), '<img width="100%" height="10"><img>');
    // past the depth limit, a dropped tag's end tag closes nothing
    assert.ok(clean(`${'<div>'.repeat(101)}a${'</div>'}b${'</div>'.repeat(100)}c`).includes('ab</div>'));
    assert.ok(clean(`${'<div>'.repeat(200)}<table><tr><td>text`).includes('text'));
    // options: own properties, read once
    let reads = 0;
    assert.throws(() => htmlOption(Object.create({ tags: { p: [] } }), 'test'), /html must be/);
    const list = ['title'];
    list[Symbol.iterator] = function* () {
      yield reads++ ? 'onclick' : 'title';
    };
    assert.deepEqual(htmlOption({ tags: { p: list } }, 'test'), { tags: { p: ['title'] } });
  });

  test('options: another list, "any", and what cannot be allowed', () => {
    assert.equal(clean('<p class="a">x <b>y</b></p>', { tags: { p: ['class'] } }), '<p class="a">x y</p>');
    assert.equal(clean('<span class="a" title="b">x</span>', { tags: { ...USER_HTML.tags, span: ['class'] } }), '<span class="a">x</span>');
    assert.equal(clean('<p>x</p>', { tags: {} }), 'x');
    assert.equal(htmlOption('any', 't'), null);
    for (const [o, message] of [
      [{ tags: { script: [] } }, /html\.tags\.script cannot be allowed/], [{ tags: { svg: [] } }, /cannot be allowed/], [{ tags: { style: [] } }, /cannot be allowed/], [{ tags: { constructor: [] } }, /cannot be allowed/],
      [{ tags: { a: ['onclick'] } }, /"onclick" cannot be allowed on a/], [{ tags: { a: ['style'] } }, /cannot be allowed/], [{ tags: { p: ['id'] } }, /cannot be allowed/], [{ tags: { p: ['href'] } }, /cannot be allowed/],
      [{ tags: { a: 'href' } }, /must be an array/], [{ tags: ['p'] }, /html must be/], ['none', /html must be/], [null, /html must be/], [{ tag: {} }, /html must be/], [{ tags: {}, urls: [] }, /unknown option html\.urls/],
    ]) assert.throws(() => htmlOption(o, 'test'), message, JSON.stringify(o));
  });

  test('random attacks: only the form that is safe comes out', () => {
    let state = Number(process.env.HTML_FUZZ_SEED ?? Math.floor(Math.random() * 2 ** 31));
    const seed = state;
    const random = (n) => {
      state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
      return (state >> 8) % n;
    };
    const pick = (a) => a[random(a.length)];
    const tags = Object.fromEntries(Object.entries(USER_HTML.tags).map(([t, a]) => [t, [...a, 'class']]));
    const names = [...Object.keys(tags), 'table', 'tr', 'td', 'li', 'p', 'a', 'svg', 'math', 'style', 'script', 'title', 'textarea', 'select', 'noscript', 'template', 'iframe', 'form', 'body', 'plaintext', 'mglyph', 'foreignObject'];
    const values = ['javascript:alert(1)', 'java\tscript:alert(1)', '&#106;avascript:alert(1)', 'javascript&colon;alert(1)', 'data:text/html,<script>', '//e/', '/a?b=1&lt=2', 'https://e/"onx="', 'mailto:a@b', '\'"><img src=x onerror=1>', '`x`', ''];
    const attribute = () => `${pick([' ', '/', '\n', ''])}${pick(['href', 'src', 'title', 'alt', 'onclick', 'STYLE', 'class', 'cite', '=x', 'a"b', "'"])}${pick(['=', ' = ', ''])}${pick(['"', "'", ''])}${pick(values)}${pick(['"', "'", ''])}`;
    const junk = ['x', '&lt;script&gt;', '<', '>', '"', "'", '&', '&#60;img&#62;', '<!--', '-->', '--!>', '<!-->', '<![CDATA[', ']]>', '<!x>', '</ p>', '<\0b>', '\0', '\r', '<//b>', '<a<b>', '</p/>', '</table>'];
    const piece = () => pick([() => `<${pick(names)}${random(2) ? attribute() : ''}${random(4) ? '' : attribute()}>`, () => `<${pick(names)}>`, () => `</${pick(names)}>`, () => `</${pick(names)}>`, () => pick(junk)])();
    const allowed = htmlOption({ tags }, 'test');
    const empty = new Set(['br', 'hr', 'img', 'wbr', 'col']);
    for (let n = 0; n < 20_000; n++) {
      let input = '';
      for (let k = random(14) + 1; k > 0; k--) input += piece();
      const output = filterHtml(input, allowed);
      const said = `seed ${seed}: ${JSON.stringify(input)} gave ${JSON.stringify(output)}`;
      const open = [];
      // text, then for each "<": a tag with quoted attributes or an end tag, one ">", and text
      const [first, ...rest] = output.split('<');
      assert.ok(!first.includes('>'), said);
      for (const part of rest) {
        const [inside, ...after] = part.split('>');
        assert.equal(after.length, 1, said);
        const m = /^(\/?)([a-z][a-z0-9]*)((?: [a-z]+="[^"]*")*)$/.exec(inside);
        assert.ok(m, said);
        const [, slash, tag, attributes] = m;
        assert.ok(Object.hasOwn(tags, tag), said);
        if (slash) {
          assert.equal(attributes, '', said);
          assert.equal(open.pop(), tag, said);
          continue;
        }
        for (const [, name, value] of attributes.matchAll(/ ([a-z]+)="([^"]*)"/g)) {
          assert.ok(tags[tag].includes(name), said);
          if (['href', 'src', 'cite'].includes(name)) assert.match(value, /^(?:(?:https?|mailto|tel):|(?![^/?#]*:))(?:[^&]|&(?:amp|lt|gt|quot);)*$/i, said);
        }
        if (!empty.has(tag)) open.push(tag);
      }
      assert.deepEqual(open, [], said);
      assert.equal(filterHtml(output, allowed), output, `the same again; ${said}`);
    }
  });

  test('time is in proportion to the input', () => {
    for (const [name, s] of Object.entries({ text: 'a <'.repeat(3e5), tags: '<b>'.repeat(3e5), ends: '</b>'.repeat(25e4), deep: '<div><ul><li><a>'.repeat(6e4), attributes: `<a ${'x=1 '.repeat(25e4)}>`, open: '<a '.repeat(3e5), comments: '<!--'.repeat(25e4), scripts: '<script></script>'.repeat(6e4), svg: '<svg>'.repeat(2e5), references: `<a href="${'&#1;&amp'.repeat(1e5)}">`, cells: `<table><tr>${'<td>'.repeat(25e4)}`, quotes: '<a b="'.repeat(15e4), spaces: `<a href="${' '.repeat(1e6)}x\x01">`, inner: `<a href="x${' '.repeat(3e4)}x">`.repeat(30), digits: `<a href="${`&#${'1'.repeat(3e4)}`}">`.repeat(30), tables: '<table>'.repeat(15e4), text2: '<table>x'.repeat(12e4) })) {
      const start = process.cpuUsage();
      clean(s);
      const { user: u, system } = process.cpuUsage(start);
      assert.ok(u + system < 3_000_000, `${name}: ${Math.round((u + system) / 1000)}ms`);
    }
  });
});

describe('[html-filter] renderString', () => {
  const t = createTemplates();
  after(() => t.close());

  test('the template and its data are filtered together, by default', async () => {
    assert.equal(exported, USER_HTML);
    assert.equal(await t.renderString('<h1>{{ a }}</h1><script>{{ a }}</script><a href="{{ u }}">k</a>', { a: '<b>', u: 'javascript:alert(1)' }), '<h1>&lt;b&gt;</h1><a>k</a>');
    assert.equal(await t.renderString('<scr{% if true %}ipt>alert(1)</scr{% endif %}ipt>x', {}), 'x');
    assert.equal(await t.renderString('<{{ t }} src=x onerror=alert(1)>', { t: 'img' }), '<img src="x">');
  });

  test('escaping a megabyte is an error of that render, not of the worker', async () => {
    const x = Array.from({ length: 1000 }, () => 1);
    for (const s of [`{% for a in x %}${'"'.repeat(1040)}{% endfor %}`, `<a title='{% for a in x %}${'"'.repeat(1000)}{% endfor %}'>`, `<a href="{% for a in x %}${'&amp;'.repeat(200)}{% endfor %}">k</a>`]) {
      const got = await t.renderString(s, { x }).then((html) => html, (e) => e.code);
      assert.ok(got === 'ERR_LOOTLESS_TEMPLATE' || got === '<a>k</a>', String(got).slice(0, 100));
    }
  });

  test('html per call and per createTemplates; mistakes reject', async () => {
    assert.equal(await t.renderString('<script>1</script>', {}, { html: 'any' }), '<script>1</script>');
    assert.equal(await t.renderString('<p>a <b>b</b></p>', {}, { html: { tags: { b: [] } } }), 'a <b>b</b>');
    assert.equal(await t.renderString('<script>1</script>', {}), '', 'one call does not change the next');
    await assert.rejects(t.renderString('x', {}, { html: { tags: { script: [] } } }), /cannot be allowed/);
    await assert.rejects(t.renderString('x', {}, { tags: {} }), /unknown option "tags"/);
    assert.equal(await t.renderString('<script>1</script>', {}, Object.create({ html: 'any' })), '');
    assert.equal(await t.renderString('<script>1</script>', {}, { get html() { return this.read ? 'any' : ((this.read = true), undefined); } }).catch((e) => e.message.includes('unknown option') || ''), '');
    assert.throws(() => createTemplates({ html: { tags: { p: ['onclick'] } } }), /cannot be allowed on p/);
    const any = createTemplates({ html: 'any', limits: { outputBytes: 100 } });
    const short = createTemplates({ limits: { outputBytes: 100 } });
    try {
      assert.equal(await any.renderString('<style>p{}</style>', {}), '<style>p{}</style>');
      await assert.rejects(short.renderString('>'.repeat(60), {}), { code: 'ERR_LOOTLESS_TEMPLATE' });
    } finally {
      await any.close();
      await short.close();
    }
  });
});
