// Accuracy corpus: JSX positive case.
export function unsafeHtml(req: { body: { html: string } }) {
  return (
    // @expect cross_site_scripting
    <div dangerouslySetInnerHTML={{ __html: req.body.html }} />
  )
}
