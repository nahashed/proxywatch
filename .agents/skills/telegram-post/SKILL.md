---
name: telegram-post
description: Format Telegram editorial posts and release announcements in MarkdownV2.
---

Apply these rules to posts in any language. Interactive bot panels, button
labels, operational alerts and diagnostic output have separate requirements.
Drafting a post does not authorize sending it.

- Use Telegram MarkdownV2. Escape literal punctuation and dynamic values in
  their correct context. Allow only bold, monospace and links for markup.
  Avoid italic and underline. Check the rendered text, including any links.
- Use at most four paragraphs separated by a blank line. The first is a
  one-sentence headline. Use two or three sentences per body paragraph,
  except for a short list summary. Count the headline toward the maximum
  of six sentences for three paragraphs or seven for four.
- Introduce lists and links with a colon. Start each list item with `—`
  followed by a space. No blank lines between items. Use at most five items
  in the entire post. They do not count toward the sentence limit. For longer
  lists, keep five and summarize the rest in one or two sentences in the next
  paragraph. Reserve space for that summary within both limits.
- Default to no emoji. Only posts longer than six sentences may use one or
  two emoji at paragraph starts. Never use emoji in consecutive posts. If
  the preceding post is unknown, omit them.
- Arrows (→, ←, ↑, ↓), parentheses and square brackets are allowed. Limit
  uppercase emphasis to two consecutive words. Use an em dash only as a list
  marker. Avoid semicolons. In Russian text, use only guillemets (« ») for
  quotations.
