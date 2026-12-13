const search = document.querySelector('#search')
const dialog = document.querySelector('dialog')
const query = document.querySelector('#query')
const results = Array.from(dialog.querySelectorAll('a'))
function filter() {
  const words = query.value.toLowerCase().trim().split(/\s+/)
  for (const result of results) {
    result.hidden = !words.every(word => result.textContent.toLowerCase().includes(word))
  }
  dialog.querySelector('[role=status]').hidden = results.some(a => !a.hidden)
  dialog.querySelector('#results').scrollTop = 0
}
function openSearch() {
  query.value = ''
  filter()
  dialog.showModal()
  query.focus()
}
search.hidden = false
search.onclick = openSearch
query.oninput = filter
query.onkeydown = event => {
  if (event.key === 'Enter') results.find(a => !a.hidden)?.click()
}
for (const result of results) result.onclick = () => dialog.close()
document.addEventListener('keydown', event => {
  if (event.key === '/' && !dialog.open && !event.ctrlKey && !event.metaKey && !event.altKey) {
    event.preventDefault()
    openSearch()
  }
})
for (const diagram of document.querySelectorAll('article img')) {
  const link = document.createElement('a')
  link.href = diagram.src
  link.title = 'Open full-size diagram'
  diagram.replaceWith(link)
  link.append(diagram)
}
if (navigator.clipboard) {
  for (const block of document.querySelectorAll('pre')) {
    const button = document.createElement('button')
    button.textContent = 'Copy'
    button.onclick = async () => {
      try {
        await navigator.clipboard.writeText(block.querySelector('code').textContent)
        button.textContent = 'Copied'
      } catch {
        button.textContent = 'Copy failed'
      }
      setTimeout(() => { button.textContent = 'Copy' }, 1800)
    }
    block.prepend(button)
  }
}
