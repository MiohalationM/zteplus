import { existsSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path/posix'
import { JSDOM } from 'jsdom'
import MarkdownIt from 'markdown-it'
import cjkFriendly from 'markdown-it-cjk-friendly'
import highlight from 'highlight.js'
import { renderMermaidSVG } from 'beautiful-mermaid'
import GithubSlugger from 'github-slugger'
import { devices, escape, github, icon, layout, source, type SearchItem } from './shared.ts'

const groups: [string, string, [string, string][]][] = [
  [
    '开始使用',
    'book-open',
    [
      ['docs/README.md', '文档中心'],
      ['README.md', '产品介绍'],
      ['docs/INSTALL-AND-RESTORE.md', '安装与恢复'],
      ['companion/README.md', 'ZTEPlus 工具箱'],
      ['docs/AUTOMATION.md', '健康中心与自动化'],
    ],
  ],
  [
    '支持机型',
    'router',
    [
      ['docs/COMPATIBILITY.md', '兼容性矩阵'],
      ['docs/devices/README.md', '硬件档案总览'],
      ...devices.map((d): [string, string] => [`docs/devices/${d.code}.md`, d.name]),
    ],
  ],
  [
    '插件开发',
    'blocks',
    [
      ['docs/PLUGIN-BETA.md', '插件安装与救援'],
      ['plugins/README.md', '打包与市场上架'],
      ['skills/zteplus-plugin-adapt/SKILL.md', 'AI 辅助封装插件'],
      ['docs/design/RPKG-V1.md', 'RPKG v1 包格式'],
      ['docs/design/PLUGIN-ECOSYSTEM.md', '生态与长期兼容'],
      ['docs/design/PLUGIN-DESIGN.md', '宿主设计'],
      ['docs/design/PLUGIN-RISK-AND-UI.md', '权限与自定义界面'],
    ],
  ],
  [
    'AI 与 MCP',
    'sparkles',
    [
      ['skills/zteplus-router/SKILL.md', 'AI 运维手册'],
      ['docs/design/MCP-STOCK-TUNING-DESIGN.md', '原厂调优与回退'],
      ['docs/design/API-CONTRACT.md', 'API 与 MCP 契约'],
      ['docs/design/CONSOLE-AND-TIMELINE.md', '控制台与时间线'],
    ],
  ],
  [
    '机型适配',
    'cpu',
    [
      ['docs/DEVICE-ADAPTATION.md', '新机型适配规范'],
      ['skills/zteplus-device-adapt/SKILL.md', 'AI 辅助适配机型'],
      ['docs/devices/CASE-STUDY-SR7410.md', 'BE7200 Pro+ 实战'],
      ['docs/design/DEVICE-VALIDATION.md', '真机与性能回归'],
    ],
  ],
  [
    '架构与贡献',
    'code-xml',
    [
      ['CONTRIBUTING.md', '贡献指南'],
      ['docs/design/ARCHITECTURE-DESIGN.md', '总体架构'],
      ['docs/design/COMPANION-ARCHITECTURE.md', '工具箱架构'],
      ['web/README.md', 'Web 控制台'],
      ['tools/README.md', '离线核验与只读巡检'],
    ],
  ],
  [
    '版本与计划',
    'history',
    [
      ['docs/versions/README.md', '发行记录'],
      ['docs/versions/v2.0.1.md', 'v2.0.1 发行说明'],
      ['docs/versions/v2.0.0.md', 'v2.0.0 发行说明'],
      ['docs/versions/v2.0.0-validation.md', 'v2.0.0 验证记录'],
      ['docs/design/V2-FEATURE-REVIEW.md', '基础功能评估'],
      ['docs/ROADMAP.md', '演进路线图'],
    ],
  ],
]
function route(file: string) {
  if (file === 'README.md') return '/docs/overview/'
  const slug = file
    .replace(/^docs\//, '')
    .replace(/(README|SKILL)\.md$/, '')
    .replace(/\.md$/, '/')
  return '/docs/' + slug.toLowerCase()
}
const pages = groups.flatMap(([group, , entries]) =>
  entries.map(([file, title]) => ({ file, title, group, path: route(file) })),
)
const md = new MarkdownIt({ html: true, linkify: false }).use(cjkFriendly)
const headings = 'h1,h2,h3,h4,h5,h6'

// Older snapshots also index CI-only fixtures in the plugin catalogue. Derive their
// names from the catalogue metadata without ever walking their directories.
const fixtures = new Set([
  ...[...source('README.md').matchAll(/双架构样例 \[`([\w-]+)`\]/g)].map((m) => m[1]),
  ...[...source('plugins/README.md').matchAll(/^\| \[([\w-]+)\/\].*?\| 双架构 CI 契约回归样例/gm)].map(
    (m) => m[1],
  ),
])
function prepare(file: string) {
  let text = source(file).replace(/^---\r?\n[\s\S]*?\n---\r?\n/, '')
  if (file === 'README.md') text = text.replace(/<p>[\s\S]*?<\/p>/, '')
  if (file === 'docs/versions/v2.0.0.md' || file === 'docs/versions/v2.0.1.md') text = text.replace(/^##/gm, '#')
  for (const id of fixtures) {
    if (!text.includes(id)) continue
    text = text
      .replace(/^### [^\n]+公开样例 [^\n]+ 的独立实机记录[^]*?(?=^## )/m, '')
      .replace(/^# \d[.)] (离线验证家庭服务在线监测|参考样例一键离线验证).*$/gm, '')
      .split('\n')
      .flatMap((line) => {
        if (!line.includes(id)) return [line]
        if (/^(\||- |\s+- |>|<a |bash |这两项检查)/.test(line)) return []
        if (/^(go run|python3 )/.test(line)) return [line.replaceAll(id, 'my-plugin')]
        if (line.startsWith('**首个公开样例')) return []
        return [
          line
            .split(/(?<=。)(?!\*\*)|(?<=。\*\*)/)
            .filter((sentence) => !sentence.includes(id))
            .join(''),
        ]
      })
      .join('\n')
  }
  return text
}

function resolveURL(file: string, url: string) {
  if (/^https?:\/\//.test(url) || url.startsWith('#')) return url
  const [ref, fragment] = decodeURIComponent(url).split('#')
  let target = join(dirname(file), ref)
  // Release notes are also rendered at the repository root on GitHub.
  if (!existsSync('../' + target) && existsSync('../' + ref)) target = ref
  if (target === '.github/ISSUE_TEMPLATE/device_adaptation.yml')
    return github + '/issues/new?template=device_adaptation.yml'
  const page = pages.find((p) => p.file === target)
  if (page) {
    const anchor = fragment === '01-前端构建契约' ? '0-快速开始前端开发者' : fragment
    return page.path + (anchor ? '#' + anchor : '')
  }
  if (target.startsWith('docs/assets/')) return target.slice(4)
  if (target === 'web/src/mark.svg') return '/assets/mark.svg'
  if (!existsSync('../' + target)) throw new Error(`${file}: missing target ${target}`)
  return `${github}/${statSync('../' + target).isDirectory() ? 'tree' : 'blob'}/main/${target}${fragment ? '#' + fragment : ''}`
}

function renderArticle(page: (typeof pages)[number], search: SearchItem[]) {
  const { file, title, path } = page
  const doc = JSDOM.fragment(md.render(prepare(file)))
  // Only retain the static markup needed for repository tables, pictures and anchors.
  for (const el of doc.querySelectorAll('*')) {
    if (
      !/^(H[1-6]|A|P|IMG|PRE|CODE|UL|LI|OL|HR|BR|BLOCKQUOTE|STRONG|EM|S|TABLE|THEAD|TBODY|TR|TH|TD|B|SUB|DIV|DETAILS|SUMMARY|PICTURE|SOURCE)$/.test(
        el.tagName,
      )
    ) {
      el.replaceWith(el.textContent)
      continue
    }
    for (const { name, value } of [...el.attributes]) {
      if (['src', 'href', 'srcset'].includes(name)) {
        el.setAttribute(name, resolveURL(file, value))
      } else if (!['id', 'alt', 'start', 'class', 'media'].includes(name)) el.removeAttribute(name)
    }
  }
  for (const img of doc.querySelectorAll('img')) img.loading = 'lazy'
  for (const link of doc.querySelectorAll('a[href]')) {
    const label = link.textContent.trim()
    const destination = pages.find((p) => link.getAttribute('href') === p.path)
    if (destination && /\.(md|MD)$/.test(label)) link.textContent = destination.title
  }
  // Long installation preambles can otherwise fill two phone screens before step one.
  if (file === 'docs/INSTALL-AND-RESTORE.md') {
    const intro = doc.querySelector('h1 + blockquote')
    if (intro) {
      const more = intro.ownerDocument.createElement('details')
      more.innerHTML = '<summary>适用机型、使用范围与安装限制</summary>'
      intro.replaceWith(more)
      more.append(intro)
      more.insertAdjacentHTML(
        'beforebegin',
        '<p>仅用于自有零售路由器。请先<a href="/devices/">核对机型与固件</a>，使用原厂管理员密码在局域网内操作，并单独保存冷备。</p>',
      )
    }
  }
  const slugger = new GithubSlugger()
  const toc: string[] = []
  let item: SearchItem = { path, title, section: '', body: '' }
  for (const el of doc.children) {
    if (el.matches(headings)) {
      const label = el.textContent.trim()
      el.id = slugger.slug(label)
      if (el.tagName === 'H1') continue
      search.push(item)
      item = { path: path + '#' + el.id, title, section: label, body: '' }
      if (el.matches('h2,h3'))
        toc.push(`<a class="${el.localName}" href="#${escape(el.id)}">${escape(label)}</a>`)
      el.insertAdjacentHTML(
        'beforeend',
        `<a class="hash" aria-label="链接到本节" href="#${escape(el.id)}">#</a>`,
      )
    } else item.body += ' ' + el.textContent.replace(/\s+/g, ' ').trim()
  }
  search.push(item)
  let figure = 0
  for (const el of doc.querySelectorAll('pre,table')) {
    const wrapper = el.ownerDocument.createElement('div')
    wrapper.className = el.tagName === 'PRE' ? 'code-block' : 'table-scroll'
    el.replaceWith(wrapper)
    if (el.tagName === 'PRE') {
      const language = el.firstElementChild?.className.replace('language-', '') || 'text'
      const code = el.querySelector('code')!
      if (language === 'mermaid') {
        const asset = '/assets/' + path.split('/').filter(Boolean).join('-') + '-' + ++figure + '.svg'
        // Stack the nodes vertically for the reading column and keep the font local.
        const svg = renderMermaidSVG(code.textContent.replace(/^flowchart LR/, 'flowchart TD'), {
          bg: '#f8fbfa',
          fg: '#142622',
          accent: '#008460',
          surface: '#e5f7f0',
          padding: 20,
        }).replace(/@import[^\n]+/g, '')
        writeFileSync('dist' + asset, svg)
        const details = el.ownerDocument.createElement('details')
        details.innerHTML = '<summary>查看图表源码</summary>'
        wrapper.replaceWith(details)
        details.append(wrapper)
        details.insertAdjacentHTML(
          'beforebegin',
          `<button data-zoom class="diagram"><img src="${asset}" alt="${escape(title)}流程图"></button>`,
        )
      } else if (highlight.getLanguage(language)) {
        code.innerHTML = highlight.highlight(code.textContent, { language }).value
      }
      wrapper.innerHTML = `<div class="code-bar">${escape(language)}<button data-copy>${icon('copy')}<span>复制</span></button></div>`
    }
    wrapper.append(el)
  }
  const article = doc.ownerDocument.createElement('article')
  article.className = 'prose'
  article.append(doc)
  return { html: article.outerHTML, toc: toc.join('') }
}

const paths = [
  ['rocket', '第一次安装', '从备份到还原原厂', '/docs/install-and-restore/'],
  ['sparkles', '接入 AI', '诊断网络与调整权限', '/docs/skills/zteplus-router/'],
  ['blocks', '开发插件', '封装服务与发布到市场', '/docs/plugins/'],
  ['router', '适配机型', '采集信息与真机验收', '/docs/device-adaptation/'],
]
function quickLinks() {
  return `<div class="doc-paths">${paths.map(([glyph, title, hint, url]) => `<a href="${url}">${icon(glyph)}<div><strong>${title}</strong><span>${hint}</span></div>${icon('chevron-right')}</a>`).join('')}</div>`
}
export function buildDocs(search: SearchItem[], write: (path: string, html: string) => void) {
  pages.forEach((page, i) => {
    const { path, title, group, file } = page
    const { html, toc } = renderArticle(page, search)
    const sidebar = groups
      .map(
        ([name, glyph, entries]) => `<section><h2>${icon(glyph)}${name}</h2>
      ${entries.map(([src, label]) => `<a href="${route(src)}"${src === file ? ' aria-current="page"' : ''}>${label}</a>`).join('')}</section>`,
      )
      .join('')
    const pager = [pages[i - 1], pages[i + 1]]
      .map((p, n) =>
        p
          ? `<a href="${p.path}"><small>${n ? '下一篇 →' : '← 上一篇'}</small>${p.title}</a>`
          : '<span></span>',
      )
      .join('')
    const main = `<div class="doc-tools"><button data-open="sidebar">${icon('panel-left')}文档导航</button>${toc ? `<button data-open="outline">本页目录${icon('list')}</button>` : ''}</div>
    <div class="doc-layout"><nav class="side" id="sidebar" aria-label="文档导航">${sidebar}</nav>
    <div class="article"><div class="crumbs"><a href="/docs/">文档</a>${icon('chevron-right')}${group}</div>
    ${i === 0 ? html.replace('</h1>', '</h1>' + quickLinks()) : html}
    <div class="edit-links"><a href="${github}/edit/main/${file}">${icon('pencil')}编辑此页</a><a href="${github}/blob/main/${file}">查看源码${icon('arrow-up-right')}</a></div>
    <nav class="pager" aria-label="相邻文档">${pager}</nav></div>
    <nav class="outline" id="outline" aria-label="本页目录">${toc ? `<strong>${icon('list')}本页目录</strong>${toc}` : ''}<a href="#main">↑ 返回顶部</a></nav>
    </div><dialog class="drawer" id="doc-drawer"><div class="drawer-top">文档中心<button data-close aria-label="关闭目录">${icon('x')}</button></div></dialog>`
    write(path, layout(path, title, main, `${title} · ${group} | ZTEPlus 文档中心`))
  })
  console.log(`Rendered ${pages.length} documents and ${search.length} searchable sections`)
}
