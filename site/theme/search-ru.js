
// mdBook 0.5.4 indexes ASCII words only. Reuse its original documents and
// Elasticlunr with a Unicode tokenizer when Russian search first opens.
(() => {
  const { fields, ref, documentStore } = window.search.index;
  const trim = word => word.replace(/^[^\p{L}\p{N}_]+|[^\p{L}\p{N}_]+$/gu, "");
  elasticlunr.Pipeline.registerFunction(trim, "unicodeTrim");
  const index = elasticlunr(function () {
    this.setRef(ref);
    fields.forEach(field => this.addField(field));
    this.pipeline.reset();
    this.pipeline.add(trim);
  });
  Object.values(documentStore.docs).forEach(doc => index.addDoc(doc, false));
  window.search.index = index.toJSON();
})();
