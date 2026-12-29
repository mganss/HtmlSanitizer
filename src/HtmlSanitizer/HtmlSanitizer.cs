using AngleSharp;
using AngleSharp.Css;
using AngleSharp.Css.Dom;
using AngleSharp.Css.Parser;
using AngleSharp.Css.Values;
using AngleSharp.Dom;
using AngleSharp.Html;
using AngleSharp.Html.Dom;
using AngleSharp.Html.Parser;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace Ganss.Xss;

/// <summary>
/// Cleans HTML documents and fragments from constructs that can lead to <a href="https://en.wikipedia.org/wiki/Cross-site_scripting">XSS attacks</a>.
/// </summary>
/// <remarks>
/// XSS attacks can occur at several levels within an HTML document or fragment:
/// <list type="bullet">
/// <item>HTML tags (e.g. the &lt;script&gt; tag)</item>
/// <item>HTML attributes (e.g. the "onload" attribute)</item>
/// <item>CSS styles (url property values)</item>
/// <item>malformed HTML or HTML that exploits parser bugs in specific browsers</item>
/// </list>
/// <para>
/// The HtmlSanitizer class addresses all of these possible attack vectors by using a sophisticated HTML parser (<a href="https://github.com/AngleSharp/AngleSharp">AngleSharp</a>).
/// </para>
/// <para>
/// In order to facilitate different use cases, HtmlSanitizer can be customized at the levels mentioned above:
/// <list type="bullet">
/// <item>You can specify the allowed HTML tags through the property <see cref="AllowedTags"/>. All other tags will be stripped.</item>
/// <item>You can specify the allowed HTML attributes through the property <see cref="AllowedAttributes"/>. All other attributes will be stripped.</item>
/// <item>You can specify the allowed CSS property names through the property <see cref="AllowedCssProperties"/>. All other styles will be stripped.</item>
/// <item>You can specify the allowed URI schemes through the property <see cref="AllowedSchemes"/>. All other URIs will be stripped.</item>
/// <item>You can specify the HTML attributes that contain URIs (such as "src", "href" etc.) through the property <see cref="UriAttributes"/>.</item>
/// </list>
/// </para>
/// </remarks>
/// <example>
/// <code>
/// <![CDATA[
/// var sanitizer = new HtmlSanitizer();
/// var html = @"<script>alert('xss')</script><div onload=""alert('xss')"" style=""background-color: test"">Test<img src=""test.gif"" style=""background-image: url(javascript:alert('xss')); margin: 10px""></div>";
/// var sanitized = sanitizer.Sanitize(html, "http://www.example.com");
/// // -> "<div style="background-color: test">Test<img style="margin: 10px" src="http://www.example.com/test.gif"></div>"
/// ]]>
/// </code>
/// </example>
public class HtmlSanitizer : IHtmlSanitizer
{
    private const string StyleAttributeName = "style";
    private const string StyleTagName = "style";
    private const string SrcdocAttributeName = "srcdoc";
    private const string SrcsetAttributeName = "srcset";

    /// <summary>
    /// How many levels of nested srcdoc documents are sanitized before the attribute is dropped.
    /// Each level costs a full parse, and legitimate markup does not nest browsing contexts this
    /// deeply, so the limit only bounds the work a hostile input can force.
    /// </summary>
    private const int MaxSrcdocDepth = 5;

    // IE6 <http://heideri.ch/jso/#80>
    private static readonly Regex CssExpression = new(@"[eE\uFF25\uFF45][xX\uFF38\uFF58][pP\uFF30\uFF50][rR\u0280\uFF32\uFF52][eE\uFF25\uFF45][sS\uFF33\uFF53]{2}[iI\u026A\uFF29\uFF49][oO\uFF2F\uFF4F][nN\u0274\uFF2E\uFF4E]", RegexOptions.Compiled);
    // Only detects that there is a url(); where its URL ends is up to ReadCssUrlFunction. The
    // whitespace run is atomic so the pattern can't backtrack into it (see 7fb4f86).
    private static readonly Regex CssUrl = new(@"[Uu][Rr\u0280][Ll\u029F](?>\s*)\(", RegexOptions.Compiled);
    private static readonly Regex CssStringLiteral = new(@"""(?>(?:[^""\\]|\\.)*)""|'(?>(?:[^'\\]|\\.)*)'", RegexOptions.Compiled | RegexOptions.Singleline);
    private static readonly Regex WhitespaceRegex = new(@"\s+", RegexOptions.Compiled);
    private static readonly CssParserOptions cssParserOptions = new()
    {
        IsIncludingUnknownDeclarations = true,
        IsIncludingUnknownRules = true,
        IsToleratingInvalidSelectors = true,
    };

    private static readonly IConfiguration defaultConfiguration = Configuration.Default.WithCss(cssParserOptions);

    private static readonly HtmlParser defaultHtmlParser = new(new HtmlParserOptions { IsScripting = true }, BrowsingContext.New(defaultConfiguration));

    // Used to relate longhand properties back to the shorthands they belong to. Only the property
    // metadata is needed, so the default factory is enough regardless of the browsing context.
    private static readonly DefaultDeclarationFactory declarationFactory = new();
    private static readonly ConcurrentDictionary<string, string[]> shorthandsOf = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, HashSet<string>> longhandsOf = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Initializes a new instance of the <see cref="HtmlSanitizer"/> class
    /// with the default options.
    /// </summary>
    public HtmlSanitizer()
    {
        AllowedTags = new HashSet<string>(HtmlSanitizerDefaults.AllowedTags, StringComparer.OrdinalIgnoreCase);
        AllowedSchemes = new HashSet<string>(HtmlSanitizerDefaults.AllowedSchemes, StringComparer.OrdinalIgnoreCase);
        AllowedAttributes = new HashSet<string>(HtmlSanitizerDefaults.AllowedAttributes, StringComparer.OrdinalIgnoreCase);
        UriAttributes = new HashSet<string>(HtmlSanitizerDefaults.UriAttributes, StringComparer.OrdinalIgnoreCase);
        UriListAttributes = new HashSet<string>(HtmlSanitizerDefaults.UriListAttributes, StringComparer.OrdinalIgnoreCase);
        AllowedCssProperties = new HashSet<string>(HtmlSanitizerDefaults.AllowedCssProperties, StringComparer.OrdinalIgnoreCase);
        AllowedAtRules = new HashSet<CssRuleType>(HtmlSanitizerDefaults.AllowedAtRules);
        AllowedClasses = new HashSet<string>(HtmlSanitizerDefaults.AllowedClasses);
        NamedPropertyTags = new HashSet<string>(HtmlSanitizerDefaults.NamedPropertyTags, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="HtmlSanitizer"/> class
    /// with the given options.
    /// </summary>
    /// <param name="options">Options to control the sanitizing.</param>
    /// <remarks>
    /// <paramref name="options"/> itself starts out pre-populated from
    /// <see cref="HtmlSanitizerDefaults"/> when constructed with <c>new HtmlSanitizerOptions()</c>,
    /// so a sanitizer built from it behaves like the parameterless constructor unless you change
    /// something. Each collection is taken from <paramref name="options"/> as given - reassigning
    /// one on <paramref name="options"/> replaces that collection's default rather than merging
    /// with it. See the remarks on <see cref="HtmlSanitizerOptions"/> and
    /// <see cref="HtmlSanitizerOptions.Empty"/>.
    /// </remarks>
    public HtmlSanitizer(HtmlSanitizerOptions options)
    {
        AllowedTags = new HashSet<string>(options.AllowedTags, StringComparer.OrdinalIgnoreCase);
        AllowedSchemes = new HashSet<string>(options.AllowedSchemes, StringComparer.OrdinalIgnoreCase);
        AllowedAttributes = new HashSet<string>(options.AllowedAttributes, StringComparer.OrdinalIgnoreCase);
        UriAttributes = new HashSet<string>(options.UriAttributes, StringComparer.OrdinalIgnoreCase);
        UriListAttributes = new HashSet<string>(options.UriListAttributes, StringComparer.OrdinalIgnoreCase);
        AllowedClasses = new HashSet<string>(options.AllowedClasses, StringComparer.OrdinalIgnoreCase);
        AllowedCssProperties = new HashSet<string>(options.AllowedCssProperties, StringComparer.OrdinalIgnoreCase);
        AllowedAtRules = new HashSet<CssRuleType>(options.AllowedAtRules);
        AllowCssCustomProperties = options.AllowCssCustomProperties;
        AllowDataAttributes = options.AllowDataAttributes;
        NamedPropertyTags = new HashSet<string>(options.NamedPropertyTags, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Gets or sets the default <see cref="Action{IComment}"/> method that encodes comments.
    /// </summary>
    public Action<IComment> EncodeComment { get; set; } = DefaultEncodeComment;

    /// <summary>
    /// Gets or sets the default <see cref="Action{IElement}"/> method that encodes literal text content.
    /// </summary>
    public Action<IElement> EncodeLiteralTextElementContent { get; set; } = DefaultEncodeLiteralTextElementContent;

    /// <summary>
    /// Gets or sets the default value indicating whether to keep child nodes of elements that are removed. Default is false.
    /// </summary>
    public static bool DefaultKeepChildNodes { get; set; } = false;

    /// <summary>
    /// Gets or sets a value indicating whether to keep child nodes of elements that are removed. Default is <see cref="DefaultKeepChildNodes"/>.
    /// </summary>
    public bool KeepChildNodes { get; set; } = DefaultKeepChildNodes;

    /// <summary>
    /// Gets or sets the default <see cref="Func{HtmlParser}"/> object that creates the parser used for parsing the input.
    /// </summary>
    public static Func<HtmlParser> DefaultHtmlParserFactory { get; set; } = () => defaultHtmlParser;

    /// <summary>
    /// Gets or sets the <see cref="Func{HtmlParser}"/> object the creates the parser used for parsing the input.
    /// </summary>
    public Func<HtmlParser> HtmlParserFactory { get; set; } = DefaultHtmlParserFactory;

    /// <summary>
    /// Gets or sets the default <see cref="IMarkupFormatter"/> object used for generating output. Default is <see cref="HtmlFormatter.Instance"/>.
    /// </summary>
    public static IMarkupFormatter DefaultOutputFormatter { get; set; } = HtmlFormatter.Instance;

    /// <summary>
    /// Gets or sets the <see cref="IMarkupFormatter"/> object used for generating output. Default is <see cref="DefaultOutputFormatter"/>.
    /// </summary>
    public IMarkupFormatter OutputFormatter { get; set; } = DefaultOutputFormatter;

    /// <summary>
    /// Gets or sets the default <see cref="IStyleFormatter"/> object used for generating CSS output. Default is <see cref="CssStyleFormatter.Instance"/>.
    /// </summary>
    public static IStyleFormatter DefaultStyleFormatter { get; set; } = CssStyleFormatter.Instance;

    /// <summary>
    /// Gets or sets the <see cref="IStyleFormatter"/> object used for generating CSS output. Default is <see cref="DefaultStyleFormatter"/>.
    /// </summary>
    public IStyleFormatter StyleFormatter { get; set; } = DefaultStyleFormatter;

    /// <summary>
    /// Gets or sets the allowed CSS at-rules such as "@media" and "@font-face".
    /// </summary>
    /// <value>
    /// The allowed CSS at-rules.
    /// </value>
    public ISet<CssRuleType> AllowedAtRules { get; private set; }

    /// <summary>
    /// Gets or sets the allowed URI schemes such as "http" and "https".
    /// </summary>
    /// <value>
    /// The allowed URI schemes.
    /// </value>
    public ISet<string> AllowedSchemes { get; private set; }

    /// <summary>
    /// Gets or sets the allowed HTML tag names such as "a" and "div".
    /// </summary>
    /// <value>
    /// The allowed tag names.
    /// </value>
    public ISet<string> AllowedTags { get; private set; }

    /// <summary>
    /// Gets or sets the allowed HTML attributes such as "href" and "alt".
    /// </summary>
    /// <value>
    /// The allowed HTML attributes.
    /// </value>
    public ISet<string> AllowedAttributes { get; private set; }

    /// <summary>
    /// Allow all HTML5 data attributes; the attributes prefixed with <c>data-</c>.
    /// </summary>
    public bool AllowDataAttributes { get; set; }

    /// <summary>
    /// Gets the HTML elements whose <c>name</c> attribute is always removed, even if <c>name</c>
    /// is in <see cref="AllowedAttributes"/>. Browsers expose the <c>name</c> of these elements as
    /// a named property on <c>document</c> (and <c>window</c>), so e.g. <c>&lt;img name=getElementById&gt;</c>
    /// would clobber <c>document.getElementById</c> on the page hosting the sanitized output.
    /// Clear this set to keep <c>name</c> on these elements.
    /// </summary>
    /// <value>
    /// The tag names. Default is <see cref="HtmlSanitizerDefaults.NamedPropertyTags"/>.
    /// </value>
    public ISet<string> NamedPropertyTags { get; private set; }

    /// <summary>
    /// Gets or sets the HTML attributes that can contain a URI such as "href".
    /// </summary>
    /// <value>
    /// The URI attributes.
    /// </value>
    public ISet<string> UriAttributes { get; private set; }

    /// <summary>
    /// Gets or sets the attributes whose value is a <em>list</em> of URLs rather than a single
    /// one, such as <c>srcset</c> and <c>ping</c>. Each entry is screened against
    /// <see cref="AllowedSchemes"/> on its own and failing entries are dropped; the attribute
    /// itself is removed only when nothing survives.
    /// </summary>
    /// <remarks>
    /// Listing such an attribute in <see cref="UriAttributes"/> instead would screen the whole
    /// value as one URL, which examines only the first entry and lets a hostile one in any later
    /// position through. This set is deliberately separate for that reason.
    /// </remarks>
    public ISet<string> UriListAttributes { get; private set; }

    /// <summary>
    /// Gets or sets the allowed CSS properties such as "font" and "margin".
    /// </summary>
    /// <value>
    /// The allowed CSS properties.
    /// </value>
    public ISet<string> AllowedCssProperties { get; private set; }

    /// <summary>
    /// Allow all custom CSS properties (variables) prefixed with <c>--</c>.
    /// </summary>
    public bool AllowCssCustomProperties { get; set; }

    /// <summary>
    /// Gets or sets a regex that must not match for legal CSS property values.
    /// </summary>
    /// <value>
    /// The regex.
    /// </value>
    public Regex DisallowCssPropertyValue { get; set; } = DefaultDisallowedCssPropertyValue;

    /// <summary>
    /// Gets or sets the allowed CSS classes. If the set is empty, all classes will be allowed.
    /// </summary>
    /// <value>
    /// The allowed CSS classes. An empty set means all classes are allowed.
    /// </value>
    public ISet<string> AllowedClasses { get; private set; }

    /// <summary>
    /// Occurs after sanitizing the document and post processing nodes.
    /// </summary>
    public event EventHandler<PostProcessDomEventArgs>? PostProcessDom;
    /// <summary>
    /// Occurs for every node after sanitizing.
    /// </summary>
    public event EventHandler<PostProcessNodeEventArgs>? PostProcessNode;
    /// <summary>
    /// Occurs before a tag is removed.
    /// </summary>
    public event EventHandler<RemovingTagEventArgs>? RemovingTag;
    /// <summary>
    /// Occurs before an attribute is removed.
    /// </summary>
    public event EventHandler<RemovingAttributeEventArgs>? RemovingAttribute;
    /// <summary>
    /// Occurs before a style is removed.
    /// </summary>
    public event EventHandler<RemovingStyleEventArgs>? RemovingStyle;
    /// <summary>
    /// Occurs before an at-rule is removed.
    /// </summary>
    public event EventHandler<RemovingAtRuleEventArgs>? RemovingAtRule;
    /// <summary>
    /// Occurs before a comment is removed.
    /// </summary>
    public event EventHandler<RemovingCommentEventArgs>? RemovingComment;
    /// <summary>
    /// Occurs before a CSS class is removed.
    /// </summary>
    public event EventHandler<RemovingCssClassEventArgs>? RemovingCssClass;
    /// <summary>
    /// Occurs when a URL is being sanitized.
    /// </summary>
    public event EventHandler<FilterUrlEventArgs>? FilterUrl;
    /// <summary>
    /// Occurs when a CSS rule is being sanitized.
    /// </summary>
    public event EventHandler<FilterCssRuleEventArgs>? FilterCssRule;

    /// <summary>
    /// Raises the <see cref="E:PostProcessDom" /> event.
    /// </summary>
    /// <param name="e">The <see cref="PostProcessDomEventArgs"/> instance containing the event data.</param>
    protected virtual void OnPostProcessDom(PostProcessDomEventArgs e)
    {
        PostProcessDom?.Invoke(this, e);
    }

    /// <summary>
    /// Raises the <see cref="E:PostProcessNode" /> event.
    /// </summary>
    /// <param name="e">The <see cref="PostProcessNodeEventArgs"/> instance containing the event data.</param>
    protected virtual void OnPostProcessNode(PostProcessNodeEventArgs e)
    {
        PostProcessNode?.Invoke(this, e);
    }

    /// <summary>
    /// Raises the <see cref="E:RemovingTag" /> event.
    /// </summary>
    /// <param name="e">The <see cref="RemovingTagEventArgs"/> instance containing the event data.</param>
    protected virtual void OnRemovingTag(RemovingTagEventArgs e)
    {
        RemovingTag?.Invoke(this, e);
    }

    /// <summary>
    /// Raises the <see cref="E:RemovingAttribute" /> event.
    /// </summary>
    /// <param name="e">The <see cref="RemovingAttributeEventArgs"/> instance containing the event data.</param>
    protected virtual void OnRemovingAttribute(RemovingAttributeEventArgs e)
    {
        RemovingAttribute?.Invoke(this, e);
    }

    /// <summary>
    /// Raises the <see cref="E:RemovingStyle" /> event.
    /// </summary>
    /// <param name="e">The <see cref="RemovingStyleEventArgs"/> instance containing the event data.</param>
    protected virtual void OnRemovingStyle(RemovingStyleEventArgs e)
    {
        RemovingStyle?.Invoke(this, e);
    }

    /// <summary>
    /// Raises the <see cref="E:RemovingAtRule" /> event.
    /// </summary>
    /// <param name="e">The <see cref="RemovingAtRuleEventArgs"/> instance containing the event data.</param>
    protected virtual void OnRemovingAtRule(RemovingAtRuleEventArgs e)
    {
        RemovingAtRule?.Invoke(this, e);
    }

    /// <summary>
    /// Raises the <see cref="E:RemovingComment" /> event.
    /// </summary>
    /// <param name="e">The <see cref="RemovingCommentEventArgs"/> instance containing the event data.</param>
    protected virtual void OnRemovingComment(RemovingCommentEventArgs e)
    {
        RemovingComment?.Invoke(this, e);
    }

    /// <summary>
    /// The default regex for disallowed CSS property values.
    /// </summary>
    public static readonly Regex DefaultDisallowedCssPropertyValue = new(@"[<>]", RegexOptions.Compiled);

    /// <summary>
    /// Raises the <see cref="E:RemovingCSSClass" /> event.
    /// </summary>
    /// <param name="e">The <see cref="RemovingCssClassEventArgs"/> instance containing the event data.</param>
    protected virtual void OnRemovingCssClass(RemovingCssClassEventArgs e)
    {
        RemovingCssClass?.Invoke(this, e);
    }

    /// <summary>
    /// Raises the <see cref="E:FilterUrl" /> event.
    /// </summary>
    /// <param name="e">The <see cref="FilterUrlEventArgs"/> instance containing the event data.</param>
    protected virtual void OnFilteringUrl(FilterUrlEventArgs e)
    {
        FilterUrl?.Invoke(this, e);
    }

    /// <summary>
    /// Raises the <see cref="E:FilterCssRule" /> event.
    /// </summary>
    /// <param name="e">The <see cref="FilterCssRuleEventArgs"/> instance containing the event data.</param>
    /// <returns>True if the CSS rule should be kept; otherwise, false.</returns>
    protected virtual bool OnFilteringCssRule(FilterCssRuleEventArgs e)
    {
        FilterCssRule?.Invoke(this, e);
        return !e.Cancel;
    }

    /// <summary>
    /// Return all nested subnodes of a node. The nodes are returned in DOM order.
    /// </summary>
    /// <param name="dom">The root node.</param>
    /// <returns>All nested subnodes.</returns>
    private static IEnumerable<INode> GetAllNodes(INode dom)
    {
        if (dom.ChildNodes.Length == 0) yield break;

        var s = new Stack<INode>();
        for (var i = dom.ChildNodes.Length - 1; i >= 0; i--)
        {
            s.Push(dom.ChildNodes[i]);
        }

        while (s.Count > 0)
        {
            var n = s.Pop();
            yield return n;

            for (var i = n.ChildNodes.Length - 1; i >= 0; i--)
            {
                s.Push(n.ChildNodes[i]);
            }
        }
    }

    /// <summary>
    /// Sanitizes the specified HTML body fragment. If a document is given, only the body part will be returned.
    /// </summary>
    /// <param name="html">The HTML body fragment to sanitize.</param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against. No resolution if empty.</param>
    /// <param name="outputFormatter">The formatter used to render the DOM. Using the <see cref="OutputFormatter"/> if null.</param>
    /// <returns>The sanitized HTML body fragment.</returns>
    public string Sanitize(string html, string baseUrl = "", IMarkupFormatter? outputFormatter = null)
    {
        using var dom = SanitizeDom(html, baseUrl);
        if (dom.Body == null) return string.Empty;
        var output = dom.Body.ChildNodes.ToHtml(outputFormatter ?? OutputFormatter);

        return output;
    }

    /// <summary>
    /// Sanitizes the specified HTML body fragment. If a document is given, only the body part will be returned.
    /// </summary>
    /// <param name="html">The HTML body fragment to sanitize.</param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against. No resolution if empty.</param>
    /// <returns>The sanitized HTML document.</returns>
    public IHtmlDocument SanitizeDom(string html, string baseUrl = "")
    {
        var parser = HtmlParserFactory();
        var dom = parser.ParseDocument("<!doctype html><html><body>" + html);

        if (dom.Body != null)
        {
            // Strip the scaffolding elements bare before sanitizing. They come from the wrapper
            // prefix above, which carries no attributes of its own, so every attribute found on
            // them originates in the caller's input: per HTML5 tree construction an <html> or
            // <body> start tag merges its attributes onto the existing element rather than
            // creating a new one, and DoSanitize screens only the descendants of its context -
            // never the context element itself, nor anything above it. Without this, an input of
            // "<body onload=alert(1)>" would leave a live event handler on the returned document
            // for any caller that serializes more of it than dom.Body.ChildNodes.
            foreach (var wrapper in new IElement?[] { dom.DocumentElement, dom.Head, dom.Body })
            {
                if (wrapper == null) continue;

                foreach (var attribute in wrapper.Attributes.ToList())
                    RemoveAttribute(wrapper, attribute, RemoveReason.NotAllowedAttribute);
            }

            DoSanitize(dom, dom.Body, baseUrl);
        }

        return dom;
    }

    /// <summary>
    /// Sanitizes the specified parsed HTML body fragment.
    /// If the document has not been parsed with CSS support then all styles will be removed.
    /// </summary>
    /// <param name="document">The parsed HTML document.</param>
    /// <param name="context">The node within which to sanitize.</param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against. No resolution if empty.</param>
    /// <returns>The sanitized HTML document.</returns>
    public IHtmlDocument SanitizeDom(IHtmlDocument document, IHtmlElement? context = null, string baseUrl = "")
    {
        DoSanitize(document, context ?? (IParentNode)document, baseUrl);

        return document;
    }

    /// <summary>
    /// Sanitizes the specified HTML fragment as if it were being inserted into an element with the
    /// given tag name, rather than into <c>&lt;body&gt;</c>.
    /// </summary>
    /// <remarks>
    /// <see cref="Sanitize(string, string, IMarkupFormatter)"/> always parses in <c>&lt;body&gt;</c>
    /// context, so markup that is only valid deeper in the tree is discarded by the parser before
    /// sanitization ever sees it - <c>&lt;th&gt;Header&lt;/th&gt;</c> becomes the bare text
    /// <c>Header</c>. Naming the context the fragment is destined for keeps that markup intact:
    /// with a context of <c>tr</c> the same input stays <c>&lt;th&gt;Header&lt;/th&gt;</c>.
    /// <para>
    /// The result is only safe in the context it was sanitized for. A fragment sanitized for
    /// <c>tr</c> must be inserted into a <c>tr</c>; putting it in a <c>div</c> instead re-runs the
    /// parser under different rules and can yield a different tree than the one that was screened.
    /// </para>
    /// <para>
    /// A fragment is parsed into a document of its own, which <see cref="PostProcessDom"/> handlers
    /// see in place of the one <see cref="Sanitize(string, string, IMarkupFormatter)"/> gives them -
    /// see the <see cref="SanitizeFragment(string, IElement, string, IMarkupFormatter)"/> overload.
    /// </para>
    /// </remarks>
    /// <param name="html">The HTML fragment to sanitize.</param>
    /// <param name="context">
    /// The tag name of the element the fragment will be inserted into, e.g. "tr" or "ul".
    /// </param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against. No resolution if empty.</param>
    /// <param name="outputFormatter">The formatter used to render the DOM. Using the <see cref="OutputFormatter"/> if null.</param>
    /// <returns>The sanitized HTML fragment.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="html"/> or <paramref name="context"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="context"/> is not a known HTML element, or names an element whose content is
    /// raw text - see the <see cref="SanitizeFragment(string, IElement, string, IMarkupFormatter)"/>
    /// overload for why those are rejected.
    /// </exception>
    public string SanitizeFragment(string html, string context, string baseUrl = "", IMarkupFormatter? outputFormatter = null)
    {
        if (context == null) throw new ArgumentNullException(nameof(context));

        var parser = HtmlParserFactory();

        // An element can only be created through a document, so one is parsed here to create it
        // from. The element contributes only its name, which is all the parser reads to pick an
        // insertion mode - the fragment's own configuration comes from the parser that parses it,
        // below. That parser is this one: taking it from the factory a second time would call a
        // caller-supplied factory twice per sanitize, where Sanitize calls it once.
        using var owner = parser.ParseDocument(string.Empty);

        IElement contextElement;

        try
        {
            contextElement = owner.CreateElement(context);
        }
        catch (Exception ex)
        {
            throw new ArgumentException($"'{context}' is not a valid element name.", nameof(context), ex);
        }

        if (contextElement is IHtmlUnknownElement)
            throw new ArgumentException($"'{context}' is not a known HTML element.", nameof(context));

        return SanitizeFragment(html, contextElement, baseUrl, outputFormatter, parser);
    }

    /// <summary>
    /// Sanitizes the specified HTML fragment as if it were being inserted into the given element,
    /// rather than into <c>&lt;body&gt;</c>.
    /// </summary>
    /// <remarks>
    /// Takes the context as an element for callers that hold one already. Only its local name is
    /// read: the parser rebuilds the context in the HTML namespace, so an element carries no more
    /// information into the parse than the tag name overload does. The element itself is left
    /// untouched, so a single context element can be reused across calls.
    /// <para>
    /// A context outside the HTML namespace is therefore rejected rather than parsed as if it were
    /// an HTML element of the same name: <c>CreateElement(NamespaceNames.SvgUri, "svg")</c> does not
    /// put the parser into foreign content, and screening a fragment under HTML rules that will be
    /// inserted under SVG or MathML ones would screen a different tree than the browser builds.
    /// Sanitize such a fragment as part of the markup that establishes the foreign context - an
    /// <c>&lt;svg&gt;</c> element and its content together - with
    /// <see cref="Sanitize(string, string, IMarkupFormatter)"/> instead.
    /// </para>
    /// <para>
    /// Elements whose content model is raw text - <c>style</c>, <c>script</c>, <c>xmp</c>,
    /// <c>iframe</c>, <c>noembed</c> and <c>noframes</c> - are rejected. In those contexts the
    /// parser produces one text node instead of a tree, so there are no tags or attributes left for
    /// the sanitizer to act on and none of the markup is escaped on the way out; the input would be
    /// returned verbatim, giving the appearance of sanitization while performing none.
    /// </para>
    /// <para>
    /// A fragment is parsed into a document of its own, whose only element is the stand-in for the
    /// context, and the fragment hangs off that stand-in detached from the document's tree. That
    /// document is what <see cref="PostProcessDom"/> handlers are given, so a handler written for
    /// <see cref="Sanitize(string, string, IMarkupFormatter)"/> finds neither a body - the property
    /// is null - nor the fragment's nodes below it. Handlers that need the nodes should use
    /// <see cref="PostProcessNode"/>, which is raised for each of them as usual.
    /// </para>
    /// </remarks>
    /// <param name="html">The HTML fragment to sanitize.</param>
    /// <param name="context">The element the fragment will be inserted into.</param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against. No resolution if empty.</param>
    /// <param name="outputFormatter">The formatter used to render the DOM. Using the <see cref="OutputFormatter"/> if null.</param>
    /// <returns>The sanitized HTML fragment.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="html"/> or <paramref name="context"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="context"/> is not in the HTML namespace, or is an element whose content is raw text.
    /// </exception>
    public string SanitizeFragment(string html, IElement context, string baseUrl = "", IMarkupFormatter? outputFormatter = null) =>
        SanitizeFragment(html, context, baseUrl, outputFormatter, parser: null);

    /// <summary>
    /// Sanitizes a fragment in the context of the given element, optionally with a parser the caller
    /// has already taken from <see cref="HtmlParserFactory"/>.
    /// </summary>
    /// <remarks>
    /// The overload taking a tag name has to build the context element before it can parse the
    /// fragment, and building it needs a parser too. Passing that parser on keeps the factory called
    /// once per sanitize either way, which matters for a factory that returns a new parser per call
    /// or that counts its calls.
    /// </remarks>
    private string SanitizeFragment(string html, IElement context, string baseUrl,
        IMarkupFormatter? outputFormatter, HtmlParser? parser)
    {
        if (html == null) throw new ArgumentNullException(nameof(html));
        if (context == null) throw new ArgumentNullException(nameof(context));

        // Only the local name of the context survives into the parse: ParseFragment rebuilds the
        // context in the HTML namespace, so an SVG or MathML element does not put the parser into
        // foreign content the way the same element does inside a document. Parsing under HTML rules
        // markup that will be inserted under foreign ones screens a different tree than the browser
        // builds, which is the guarantee this method exists to give, so those contexts are rejected
        // rather than silently mis-parsed.
        //
        // Rejecting them is also what makes the raw text check below sound. That check reads the
        // flags of the element handed in, but the parse runs in the HTML element of the same name,
        // and the two disagree outside the HTML namespace: an SVG <script> carries SvgMember alone,
        // no LiteralText, while the parse it produces is an HTML <script> - raw text, emitted
        // verbatim. Checking the flags here would pass and the input would come back unsanitized.
        if (context.NamespaceUri != NamespaceNames.HtmlUri)
            throw new ArgumentException(
                $"'{context.LocalName}' is not in the HTML namespace. The fragment parser takes only the " +
                "local name of the context and parses in the HTML namespace, so a fragment meant for " +
                "foreign content would be parsed by rules other than the ones it will be inserted under.",
                nameof(context));

        if (context.Flags.HasFlag(NodeFlags.LiteralText))
            throw new ArgumentException(
                $"'{context.LocalName}' holds raw text, so a fragment parsed in it cannot be sanitized. " +
                "Sanitize the fragment in the context it will be rendered as markup in instead.",
                nameof(context));

        parser ??= HtmlParserFactory();

        var nodes = parser.ParseFragment(html, context);

        if (nodes.Length == 0) return string.Empty;

        // ParseFragment builds the nodes under a stand-in for the context element inside a document
        // of its own, and that stand-in is the parent to sanitize within: it holds exactly the fragment
        // and nothing else, while still standing in for the context so selectors and the CSS object
        // model see the same shape the fragment will have once inserted.
        if (nodes[0].Parent is not INode parent || parent is not IParentNode parentNode) return string.Empty;

        // The parent stands in for the document here, rather than the document it belongs to, because
        // the fragment hangs off it without being attached to that document's tree: a style element
        // inside the fragment is registered in neither the document's stylesheet list nor its
        // descendants, so sanitizing from the document would search past the fragment entirely and
        // leave its CSS untouched. Post processing still reaches the document through the parent's
        // owner, which is set even while the subtree is detached.
        //
        // That document is one ParseFragment created for this call and holds resources of its own,
        // as the one Sanitize parses does, so it is disposed here as well - after the output has
        // been rendered from the subtree, which the using scope ensures.
        using var fragmentOwner = parent.Owner;

        DoSanitize(parent, parentNode, baseUrl);

        return parent.ChildNodes.ToHtml(outputFormatter ?? OutputFormatter);
    }

    /// <summary>
    /// Sanitizes the specified HTML document. Even if only a fragment is given, a whole document will be returned.
    /// </summary>
    /// <param name="html">The HTML document to sanitize.</param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against. No resolution if empty.</param>
    /// <param name="outputFormatter">The formatter used to render the DOM. Using the <see cref="OutputFormatter"/> if null.</param>
    /// <returns>The sanitized HTML document.</returns>
    public string SanitizeDocument(string html, string baseUrl = "", IMarkupFormatter? outputFormatter = null)
    {
        var parser = HtmlParserFactory();
        using var dom = parser.ParseDocument(html);

        DoSanitize(dom, dom, baseUrl);

        var output = dom.ToHtml(outputFormatter ?? OutputFormatter);

        return output;
    }

    /// <summary>
    /// Sanitizes the specified HTML document. Even if only a fragment is given, a whole document will be returned.
    /// </summary>
    /// <param name="html">The HTML document to sanitize.</param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against. No resolution if empty.</param>
    /// <param name="outputFormatter">The formatter used to render the DOM. Using the <see cref="OutputFormatter"/> if null.</param>
    /// <returns>The sanitized HTML document.</returns>
    public string SanitizeDocument(Stream html, string baseUrl = "", IMarkupFormatter? outputFormatter = null)
    {
        var parser = HtmlParserFactory();
        using var dom = parser.ParseDocument(html);

        DoSanitize(dom, dom, baseUrl);

        var output = dom.ToHtml(outputFormatter ?? OutputFormatter);

        return output;
    }

    /// <summary>
    /// Removes all comment nodes from a list of nodes.
    /// </summary>
    /// <param name="context">The node within which to remove comments.</param>
    /// <returns><c>true</c> if any comments were removed; otherwise, <c>false</c>.</returns>
    private void RemoveComments(INode context)
    {
        var comments = GetAllNodes(context).OfType<IComment>().ToList();

        if (comments.Count == 0) return;

        var removing = new HashSet<IComment>();

        foreach (var comment in comments)
        {
            EncodeComment(comment);

            var e = new RemovingCommentEventArgs(comment);
            OnRemovingComment(e);

            if (!e.Cancel)
                removing.Add(comment);
        }

        if (removing.Count == 0) return;

        // One parent at a time, for the reason SetChildNodes gives: removing n comments from one
        // long child list one by one is quadratic. Comments are leaves, so unlike the tag groups
        // in RemoveTags these are independent of each other and need no ordering.
        foreach (var group in removing.Where(c => c.Parent is not null).GroupBy(c => c.Parent!))
        {
            var parent = group.Key;

            if (parent.ChildNodes.Length <= WideParentThreshold)
            {
                foreach (var comment in group)
                    comment.Remove();

                continue;
            }

            var keep = new List<INode>(parent.ChildNodes.Length);

            foreach (var child in parent.ChildNodes)
            {
                if (child is not IComment comment || !removing.Contains(comment))
                    keep.Add(child);
            }

            SetChildNodes(parent, keep);
        }
    }

    private static void DefaultEncodeComment(IComment comment)
    {
        var escapedText = comment.TextContent.Replace("<", "&lt;").Replace(">", "&gt;");
        if (escapedText != comment.TextContent)
            comment.TextContent = escapedText;
    }

    private static void DefaultEncodeLiteralTextElementContent(IElement tag)
    {
        var escapedHtml = tag.InnerHtml.Replace("<", "&lt;").Replace(">", "&gt;");
        if (escapedHtml != tag.InnerHtml)
            tag.InnerHtml = escapedHtml;
        if (tag.InnerHtml != escapedHtml) // setting InnerHtml does not work for noscript
            tag.SetInnerText(escapedHtml);
    }

    private void DoSanitize(INode dom, IParentNode context, string baseUrl = "", int srcdocDepth = 0)
    {
        // remove disallowed tags
        RemoveTags(context.QuerySelectorAll("*").Where(t => !IsAllowedTag(t)).ToList());

        // always encode text in raw data content, except in style elements: their content is
        // sanitized as CSS by SanitizeStyleSheets below, which owns every style element.
        //
        // Matched by local name rather than by type on purpose. A <style> keeps the namespace it
        // was parsed in, and AngleSharp gives each namespace a different class: HtmlStyleElement
        // in HTML, SvgStyleElement in SVG, and in MathML a plain MathElement with no style
        // interface at all. So "is IHtmlStyleElement" would let the SVG and MathML ones fall
        // through to the encoder and out of the CSS sanitizer, and even ILinkStyle - shared by
        // the HTML and SVG classes - would still miss MathML. The local name catches all three.
        foreach (var tag in context.QuerySelectorAll("*")
            .Where(t => t.LocalName != StyleTagName
                && t.Flags.HasFlag(NodeFlags.LiteralText)
                && !string.IsNullOrWhiteSpace(t.InnerHtml)))
        {
            EncodeLiteralTextElementContent(tag);
        }

        SanitizeStyleSheets(dom, baseUrl);

        // cleanup attributes
        ISet<string>? allowedClasses = null;

        foreach (var tag in context.QuerySelectorAll("*").ToList())
        {
            if (tag is IHtmlTemplateElement templateElement && templateElement.Content is IDocumentFragment fragment)
            {
                DoSanitize(fragment, fragment, baseUrl, srcdocDepth);
            }

            // remove disallowed attributes
            foreach (var attribute in tag.Attributes.Where(a => !IsAllowedAttribute(tag, a)).ToList())
            {
                RemoveAttribute(tag, attribute, RemoveReason.NotAllowedAttribute);
            }

            // sanitize the content of a surviving srcdoc attribute
            SanitizeSrcdoc(tag, baseUrl, srcdocDepth);

            // sanitize URLs in URL-marked attributes
            foreach (var attribute in tag.Attributes.Where(a => IsUriAttribute(a) && !IsUriListAttribute(a)).ToList())
            {
                var url = SanitizeUrl(tag, attribute.Value, baseUrl);

                if (url == null)
                    RemoveAttribute(tag, attribute, RemoveReason.NotAllowedUrlValue);
                else
                    tag.SetAttribute(attribute.Name, url);
            }

            // sanitize every entry of attributes holding a list of URLs
            foreach (var attribute in tag.Attributes.Where(IsUriListAttribute).ToList())
            {
                SanitizeUriList(tag, attribute, baseUrl);
            }

            // sanitize the style attribute
            var oldStyleEmpty = string.IsNullOrEmpty(tag.GetAttribute(StyleAttributeName));
            SanitizeStyle(tag, baseUrl);

            // sanitize the value of the attributes
            foreach (var attribute in tag.Attributes.ToList())
            {
                // The '& Javascript include' is a possible method to execute Javascript and can lead to XSS.
                // (see https://www.owasp.org/index.php/XSS_Filter_Evasion_Cheat_Sheet#.26_JavaScript_includes)
                if (attribute.Value.Contains("&{"))
                {
                    RemoveAttribute(tag, attribute, RemoveReason.NotAllowedValue);
                }
                else
                {
                    if (AllowedClasses.Count > 0 && attribute.Name == "class")
                    {
                        allowedClasses ??= GetOrdinalAllowedClasses();
                        SanitizeClassAttribute(tag, attribute, allowedClasses);
                    }
                    else if (!oldStyleEmpty && attribute.Name == StyleAttributeName && string.IsNullOrEmpty(attribute.Value))
                    {
                        RemoveAttribute(tag, attribute, RemoveReason.StyleAttributeEmpty);
                    }
                }
            }
        }

        if (context is INode node)
        {
            RemoveComments(node);
        }

        var doc = dom as IHtmlDocument ?? dom.Owner as IHtmlDocument;

        if (doc != null)
        {
            DoPostProcess(doc, context as INode);
        }
    }

    /// <summary>
    /// Sanitizes an attribute whose value is a list of URLs, screening each entry on its own.
    /// </summary>
    /// <remarks>
    /// Screening the raw value as a single URL would only ever examine the first entry, letting
    /// <c>srcset="ok.jpg 1x, javascript:alert(1) 2x"</c> through intact. Entries that fail are
    /// dropped individually and the surviving ones are kept, so hostile candidates are removed
    /// without discarding the usable ones; the attribute goes only when nothing is left.
    /// <para>
    /// <c>srcset</c> is parsed with AngleSharp's <see cref="SourceSet"/>, which implements the
    /// HTML candidate-string grammar - a comma separates candidates, but a comma may also sit
    /// inside a URL, so splitting the text naively would corrupt valid values. The other list
    /// attributes are whitespace-separated and need no such grammar.
    /// </para>
    /// </remarks>
    private void SanitizeUriList(IElement tag, IAttr attribute, string baseUrl)
    {
        var value = attribute.Value;

        if (string.IsNullOrWhiteSpace(value))
        {
            RemoveAttribute(tag, attribute, RemoveReason.NotAllowedUrlValue);
            return;
        }

        var sanitized = attribute.Name.Equals(SrcsetAttributeName, StringComparison.OrdinalIgnoreCase)
            ? SanitizeSrcset(tag, value, baseUrl)
            : SanitizeUrlList(tag, value, baseUrl);

        if (sanitized == null)
            RemoveAttribute(tag, attribute, RemoveReason.NotAllowedUrlValue);
        else
            tag.SetAttribute(attribute.Name, sanitized);
    }

    /// <summary>
    /// Screens each candidate of a <c>srcset</c> value, preserving the descriptor that belongs to
    /// each surviving URL. Returns null when no candidate survives.
    /// </summary>
    private string? SanitizeSrcset(IElement tag, string value, string baseUrl)
    {
        var kept = new List<string>();

        foreach (var candidate in SourceSet.Parse(value))
        {
            var candidateUrl = candidate.Url;

            if (candidateUrl == null || candidateUrl.Length == 0) continue;

            var url = SanitizeUrl(tag, candidateUrl, baseUrl);

            if (url == null) continue;

            kept.Add(string.IsNullOrEmpty(candidate.Descriptor)
                ? url
                : $"{url} {candidate.Descriptor}");
        }

        return kept.Count > 0 ? string.Join(", ", kept) : null;
    }

    /// <summary>
    /// Screens each entry of a whitespace-separated URL list such as <c>ping</c> or
    /// <c>archive</c>. Returns null when no entry survives.
    /// </summary>
    private string? SanitizeUrlList(IElement tag, string value, string baseUrl)
    {
        var kept = new List<string>();

        foreach (var entry in value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            var url = SanitizeUrl(tag, entry, baseUrl);

            if (url != null) kept.Add(url);
        }

        return kept.Count > 0 ? string.Join(" ", kept) : null;
    }

    /// <summary>
    /// Sanitizes the content of a <c>srcdoc</c> attribute, which holds a nested HTML document
    /// rather than a URL or plain text.
    /// </summary>
    /// <remarks>
    /// A browser parses <c>srcdoc</c> into its own browsing context and runs whatever it finds,
    /// so an unsanitized value is an unfiltered script channel. It cannot be secured the way
    /// other attributes are: marking it as a URI attribute applies URL screening, which is the
    /// wrong check for markup, and leaving it to <see cref="AllowedAttributes"/> alone gives
    /// callers no safe way to permit the attribute at all. Instead the value is sanitized as
    /// HTML with this same sanitizer, so the nested document is held to exactly the policy the
    /// outer one is.
    /// </remarks>
    private void SanitizeSrcdoc(IElement tag, string baseUrl, int srcdocDepth)
    {
        var attribute = tag.Attributes.FirstOrDefault(a =>
            a.Name.Equals(SrcdocAttributeName, StringComparison.OrdinalIgnoreCase));

        if (attribute == null || string.IsNullOrEmpty(attribute.Value))
            return;

        // Nested srcdoc documents each cost a full parse. Rather than recurse without bound,
        // drop the attribute once the limit is reached: the nested content is unexamined at that
        // point, so keeping it would be keeping something unsanitized.
        if (srcdocDepth >= MaxSrcdocDepth)
        {
            RemoveAttribute(tag, attribute, RemoveReason.NotAllowedValue);
            return;
        }

        var parser = HtmlParserFactory();
        using var nested = parser.ParseDocument("<!doctype html><html><body>" + attribute.Value);

        if (nested.Body == null)
        {
            RemoveAttribute(tag, attribute, RemoveReason.NotAllowedValue);
            return;
        }

        DoSanitize(nested, nested.Body, baseUrl, srcdocDepth + 1);

        tag.SetAttribute(attribute.Name, nested.Body.ChildNodes.ToHtml(OutputFormatter));
    }

    private void SanitizeStyleSheets(INode node, string baseUrl)
    {
        var handled = new HashSet<IElement>();

        foreach (var styleSheet in node.GetStyleSheets().OfType<ICssStyleSheet>())
        {
            SanitizeStyleSheet(styleSheet, styleSheet.OwnerNode, baseUrl);
            handled.Add(styleSheet.OwnerNode);
        }

        // The CSS object model only exposes a stylesheet for a style element whose type attribute
        // it recognizes as CSS. A <style type=""> is applied as CSS by browsers - the HTML standard
        // defaults an absent *or empty* type to text/css - but yields no stylesheet here, so its
        // content would reach the output untouched: it is neither sanitized above nor encoded as
        // literal text in DoSanitize. Recover a stylesheet for whatever the loop above did not
        // cover by re-parsing the element's content as a fresh, type-less <style> tag through the
        // configured HtmlParserFactory - the CSS object model always recognizes that - rather than
        // reproducing the MIME matching of each browser, which is what left the gap. Using
        // HtmlParserFactory here, the same factory the rest of the document was parsed with, keeps
        // this path's CSS parsing options in sync with the primary one instead of needing a second,
        // independently configured parser that could drift out of step with it.
        if (node is not IParentNode parent)
            return;

        foreach (var styleTag in parent.QuerySelectorAll(StyleTagName).Where(t => !handled.Contains(t)).ToList())
        {
            var reparsed = HtmlParserFactory().ParseDocument($"<style>{styleTag.TextContent}</style>");
            var styleSheet = reparsed.GetStyleSheets().OfType<ICssStyleSheet>().FirstOrDefault();

            if (styleSheet != null)
                SanitizeStyleSheet(styleSheet, styleTag, baseUrl);
            else
                // A type-less <style> tag should always yield a stylesheet; if it somehow doesn't,
                // fail closed rather than leaving the original, unsanitized content in place.
                styleTag.InnerHtml = string.Empty;
        }
    }

    private void SanitizeStyleSheet(ICssStyleSheet styleSheet, IElement styleTag, string baseUrl)
    {
        // Rules are not taken out of the CSS object model. In AngleSharp.Css, reading the Length of
        // a rule list, reading a rule by index and removing a rule each take time linear in the
        // length of the list, so removing rules in place, or even walking the list by index, made
        // a style sheet with many rules take quadratic time. Instead, each rule list is read once,
        // and the rules that are dropped are left out when the style sheet is written, through
        // CssRuleReplacementFormatter. Without anything to leave out, the style sheet is written as is.
        Dictionary<ICssRule, ICssRule?>? replacements = null;
        SanitizeRuleList(styleSheet.Rules, styleTag, baseUrl, ref replacements);

        var formatter = replacements == null ? StyleFormatter : new CssRuleReplacementFormatter(StyleFormatter, replacements);
        styleTag.InnerHtml = styleSheet.ToCss(formatter).Replace("<", "\\3c ");
    }

    /// <summary>
    /// Sanitizes the rules of a rule list.
    /// </summary>
    /// <param name="rules">The rule list.</param>
    /// <param name="styleTag">The style element the rules belong to.</param>
    /// <param name="baseUrl">The base URL.</param>
    /// <param name="replacements">The rules to be written differently: <c>null</c> to leave a rule out,
    /// or a <see cref="FilteredGroupingRule"/> or <see cref="FilteredStyleRule"/> for a rule some of whose rules are left out.
    /// Created on the first replacement.</param>
    /// <returns>The rules to be written in place of the list, if any rule of it is replaced; otherwise, <c>null</c>.</returns>
    private List<ICssRule>? SanitizeRuleList(ICssRuleList rules, IElement styleTag, string baseUrl,
        ref Dictionary<ICssRule, ICssRule?>? replacements)
    {
        // Enumerating the list takes linear time, unlike indexing it (see SanitizeStyleSheet). The
        // snapshot also keeps the loop intact if a FilterCssRule handler changes the list.
        var snapshot = rules.ToList();
        List<ICssRule>? result = null;

        for (var i = 0; i < snapshot.Count; i++)
        {
            var rule = snapshot[i];
            ICssRule? replacement = rule;

            if (!SanitizeStyleRule(rule, styleTag, baseUrl, ref replacements) && RemoveAtRule(styleTag, rule))
            {
                replacement = null;
                replacements ??= new Dictionary<ICssRule, ICssRule?>(ReferenceComparer<ICssRule>.Instance);
                replacements[rule] = null;

                // Declarations that follow a nested rule are a rule of their own, which AngleSharp.Css
                // writes without asking the formatter, so leaving it out takes emptying it.
                if (rule is ICssStyleRule { Parent: not null } nestedRule)
                    nestedRule.Style.CssText = string.Empty;
            }
            else if (replacements != null && replacements.TryGetValue(rule, out var filtered))
            {
                // a grouping or style rule some of whose rules were left out
                replacement = filtered;
            }

            if (result == null && replacement != rule)
                result = snapshot.GetRange(0, i);

            if (result != null && replacement != null)
                result.Add(replacement);
        }

        return result;
    }

    private bool SanitizeStyleRule(ICssRule rule, IElement styleTag, string baseUrl, ref Dictionary<ICssRule, ICssRule?>? replacements)
    {
        if (!AllowedAtRules.Contains(rule.Type)) return false;

        if (FilterCssRule != null)
        {
            var e = new FilterCssRuleEventArgs(styleTag, rule, baseUrl);
            if (!OnFilteringCssRule(e))
                return false;
        }

        if (rule is ICssStyleRule styleRule)
        {
            if (!IsSelfContainedSelector(styleRule.SelectorText))
                return false;

            SanitizeStyleDeclaration(styleTag, styleRule.Style, baseUrl);

            // CSS nesting: a style rule can hold further style rules and at-rules.
            var kept = SanitizeRuleList(styleRule.Rules, styleTag, baseUrl, ref replacements);

            // SanitizeRuleList creates the replacements when it returns a list
            if (kept != null)
                replacements![rule] = new FilteredStyleRule(styleRule, kept, replacements);
        }
        else
        {
            if (!HasSelfContainedPrelude(rule))
                return false;

            if (rule is ICssGroupingRule or ICssKeyframesRule)
            {
                var childRules = rule is ICssGroupingRule groupingRule ? groupingRule.Rules : ((ICssKeyframesRule)rule).Rules;
                var kept = SanitizeRuleList(childRules, styleTag, baseUrl, ref replacements);

                // SanitizeRuleList creates the replacements when it returns a list
                if (kept != null)
                    replacements![rule] = new FilteredGroupingRule(rule, kept, replacements);
            }
            else if (rule is ICssPageRule pageRule)
            {
                SanitizeStyleDeclaration(styleTag, pageRule.Style, baseUrl);
            }
            else if (rule is ICssKeyframeRule keyFrameRule)
            {
                SanitizeStyleDeclaration(styleTag, keyFrameRule.Style, baseUrl);
            }
            else if (rule is ICssFontFaceRule fontFaceRule)
            {
                return SanitizeFontFaceRule(styleTag, fontFaceRule, baseUrl);
            }
            else if (rule is ICssImportRule importRule)
            {
                // The browser fetches the imported style sheet, so its URL has to clear the same
                // scheme check as any other. The rule is not rewritten - that would mean rebuilding
                // its text and re-escaping the URL - so one that does not pass is dropped instead.
                return SanitizeUrl(styleTag, importRule.Href, baseUrl) != null;
            }
        }

        return true;
    }

    /// <summary>
    /// Determines whether a browser reading a selector is sure to find nothing but a selector in it.
    /// </summary>
    /// <remarks>
    /// The parser tolerates invalid selectors, because it doesn't know every selector that browsers
    /// do (e.g. <c>::-webkit-scrollbar</c>). It keeps such a selector as the text up to the next
    /// <c>{</c>, which can include whole at-rules: a browser may well recover earlier, and read
    /// <c>@;@import "x";p</c> as an <c>@import</c> followed by a rule. No selector contains
    /// <c>@</c>, <c>;</c>, a brace or a <c>url()</c>, unless it is escaped or in a string, nor a
    /// string, comment or escape that doesn't end, which could take in what is written after it.
    /// </remarks>
    /// <param name="selector">The text of the selector.</param>
    /// <returns><c>true</c> if the selector can be kept; otherwise, <c>false</c>.</returns>
    private static bool IsSelfContainedSelector(string? selector)
    {
        if (selector == null)
            return false;

        // The selector without its strings and comments, to look for url() in
        var rest = new StringBuilder(selector.Length);

        for (var i = 0; i < selector.Length; i++)
        {
            var c = selector[i];

            switch (c)
            {
                case '@' or ';' or '{' or '}':
                    return false;

                case '\\':
                    if (i + 1 >= selector.Length || IsCssNewline(selector[i + 1]))
                        return false;

                    rest.Append(c).Append(selector[++i]);
                    break;

                case '"' or '\'':
                    for (i++; i < selector.Length && selector[i] != c; i++)
                    {
                        if (selector[i] == '\\')
                            i++;
                        else if (IsCssNewline(selector[i]))
                            return false;
                    }

                    if (i >= selector.Length)
                        return false;

                    rest.Append(' ');
                    break;

                case '/' when i + 1 < selector.Length && selector[i + 1] == '*':
                    var end = selector.IndexOf("*/", i + 2, StringComparison.Ordinal);

                    if (end < 0)
                        return false;

                    i = end + 1;
                    rest.Append(' ');
                    break;

                default:
                    rest.Append(c);
                    break;
            }
        }

        // Quotes and comments mean nothing inside an unquoted url(), so the scan above can't be
        // relied on past one. Up to the first one it can, so none goes unnoticed.
        var decoded = DecodeCss(rest.ToString());

        // In a style rule, browsers read "--x: y {}" as the declaration of a custom property.
        return !CssUrl.IsMatch(decoded)
            && !decoded.TrimStart().StartsWith("--", StringComparison.Ordinal);
    }

    /// <summary>
    /// Determines whether what is written in front of the block of an at-rule, or in place of one,
    /// is sure to end where it should (see <see cref="IsSelfContainedCss"/>).
    /// </summary>
    private static bool HasSelfContainedPrelude(ICssRule rule)
    {
        var formatter = new CssPreludeFormatter();
        rule.ToCss(TextWriter.Null, formatter);

        return formatter.Preludes.TrueForAll(IsSelfContainedCss);
    }

    /// <summary>
    /// Determines whether a declaration's value can be written as it is.
    /// </summary>
    /// <remarks>
    /// Identifiers are written with their escapes resolved, so <c>a\3b zoom\3a 3</c>, a single
    /// name, becomes <c>a;zoom:3</c>, which is a declaration of its own. An escaped backslash does
    /// the same one step later: <c>a\5c 3b</c> becomes <c>a\3b</c>, and that <c>a;</c> once the
    /// declarations are written and read again, so a value with an escape has to read back unchanged.
    /// </remarks>
    /// <param name="property">The declaration.</param>
    /// <param name="value">The value as it is written.</param>
    /// <returns><c>true</c> if the value can be written; otherwise, <c>false</c>.</returns>
    private static bool IsSelfContainedValue(string property, string value)
    {
        if (!IsSelfContainedCss(value))
            return false;

        // Strings are written with their escapes, so these are not affected.
        if (value.IndexOf('\\') < 0 || CssStringLiteral.Replace(value, string.Empty).IndexOf('\\') < 0)
            return true;

        return new CssParser(cssParserOptions).ParseDeclaration($"{property}: {value}")?.GetPropertyValue(property) == value;
    }

    /// <summary>
    /// Determines whether a part of a style sheet, a declaration's value or the prelude of an
    /// at-rule, is sure to end where it should for a browser, neither before nor after: outside of
    /// parentheses and brackets it has no semicolon or brace, and every string, comment,
    /// <c>url()</c>, parenthesis and bracket in it is closed.
    /// </summary>
    /// <param name="css">The text as it is written.</param>
    /// <returns><c>true</c> if the text is self-contained; otherwise, <c>false</c>.</returns>
    private static bool IsSelfContainedCss(string? css)
    {
        if (css == null)
            return true;

        var closers = new Stack<char>();

        // The text so far with its escapes resolved, to recognize url() by
        var decoded = new StringBuilder(css.Length);

        for (var i = 0; i < css.Length;)
        {
            var c = css[i];

            if (c == '\\')
            {
                if (i + 1 >= css.Length)
                    return false;

                i = AppendCssEscape(css, i, decoded);
                continue;
            }

            i++;

            switch (c)
            {
                case '"' or '\'':
                    while (i < css.Length && css[i] != c)
                    {
                        if (IsCssNewline(css[i]))
                            return false;

                        i += css[i] == '\\' ? 2 : 1;
                    }

                    if (i++ >= css.Length)
                        return false;

                    break;

                case '/' when i < css.Length && css[i] == '*':
                    var end = css.IndexOf("*/", i + 1, StringComparison.Ordinal);

                    if (end < 0)
                        return false;

                    i = end + 2;
                    // Keeps "ur/**/l(" from being taken for url()
                    decoded.Append(' ');
                    continue;

                case '(' when IsUnquotedCssUrl(decoded, css, i - 1, lookalikes: false):
                    while (i < css.Length && css[i] != ')')
                        i += css[i] == '\\' ? 2 : 1;

                    if (i++ >= css.Length)
                        return false;

                    break;

                case '(':
                    closers.Push(')');
                    break;

                case '[':
                    closers.Push(']');
                    break;

                case '{' when closers.Count > 0:
                    closers.Push('}');
                    break;

                case ')' or ']' or '}' when closers.Count > 0 && closers.Peek() == c:
                    closers.Pop();
                    break;

                case ')' or ']' or '{' or '}':
                case ';' when closers.Count == 0:
                    return false;
            }

            decoded.Append(c);
        }

        return closers.Count == 0;
    }

    /// <summary>
    /// Sanitizes the declarations of an <c>@font-face</c> rule.
    /// </summary>
    /// <remarks>
    /// <para>
    /// An <c>@font-face</c> rule carries declarations like a style rule does, but the CSS object
    /// model exposes them as <see cref="ICssProperties"/> rather than an
    /// <see cref="ICssStyleDeclaration"/>, so <see cref="SanitizeStyleDeclaration"/> cannot be
    /// reused. Checking them here is what keeps the <c>src</c> descriptor - a URL the browser
    /// really does request - subject to <see cref="AllowedSchemes"/> and to base URL resolution.
    /// </para>
    /// <para>
    /// The object model offers no way to drop a single declaration from the rule, and a font whose
    /// source has been taken away is of no use, so anything unacceptable removes the whole rule.
    /// </para>
    /// </remarks>
    /// <param name="styleTag">The style element the rule belongs to.</param>
    /// <param name="fontFaceRule">The rule to sanitize.</param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against.</param>
    /// <returns><c>true</c> if the rule can be kept; otherwise, <c>false</c>.</returns>
    private bool SanitizeFontFaceRule(IElement styleTag, ICssFontFaceRule fontFaceRule, string baseUrl)
    {
        // Materialized because the declarations are updated while going through them.
        foreach (var property in ((IEnumerable<ICssProperty>)fontFaceRule).ToList())
        {
            if (!IsAllowedCssProperty(DecodeCss(property.Name)) || !IsSelfContainedCss(property.Value))
                return false;

            var value = DecodeCss(property.Value);
            var sanitized = SanitizeCssValue(styleTag, value, baseUrl, out _);

            if (sanitized == null)
                return false;

            if (sanitized != value)
                property.Value = sanitized;
        }

        return true;
    }

    /// <summary>
    /// Performs post processing on all nodes in the document.
    /// </summary>
    /// <param name="dom">The HTML document.</param>
    /// <param name="context">The node within which to post process all nodes.</param>
    private void DoPostProcess(IHtmlDocument dom, INode? context)
    {
        if (PostProcessNode != null)
        {
            dom.Normalize();

            if (context != null)
            {
                var nodes = GetAllNodes(context).ToList();
                foreach (var node in nodes)
                {
                    var e = new PostProcessNodeEventArgs(dom, node);
                    OnPostProcessNode(e);
                    if (e.ReplacementNodes.Count != 0)
                    {
                        ((IChildNode)node).Replace([.. e.ReplacementNodes]);
                    }
                }
            }
        }

        if (PostProcessDom != null)
        {
            var e = new PostProcessDomEventArgs(dom);
            OnPostProcessDom(e);
        }
    }

    /// <summary>
    /// Determines whether the specified attribute can contain a URI.
    /// </summary>
    /// <param name="attribute">The attribute.</param>
    /// <returns><c>true</c> if the attribute can contain a URI; otherwise, <c>false</c>.</returns>
    private bool IsUriAttribute(IAttr attribute)
    {
        return UriAttributes.Contains(attribute.Name);
    }

    private bool IsUriListAttribute(IAttr attribute)
    {
        return UriListAttributes.Contains(attribute.Name);
    }

    /// <summary>
    /// Determines whether the specified tag is allowed.
    /// </summary>
    /// <param name="tag">The tag.</param>
    /// <returns><c>true</c> if the tag is allowed; otherwise, <c>false</c>.</returns>
    private bool IsAllowedTag(IElement tag)
    {
        return AllowedTags.Contains(tag.NodeName);
    }

    /// <summary>
    /// Determines whether the specified attribute is allowed.
    /// </summary>
    /// <param name="tag">The element the attribute belongs to.</param>
    /// <param name="attribute">The attribute.</param>
    /// <returns><c>true</c> if the attribute is allowed; otherwise, <c>false</c>.</returns>
    private bool IsAllowedAttribute(IElement tag, IAttr attribute)
    {
        // the name of these elements becomes a named property on document/window (DOM clobbering)
        if (string.Equals(attribute.Name, "name", StringComparison.OrdinalIgnoreCase)
            && NamedPropertyTags.Contains(tag.LocalName))
            return false;

        return AllowedAttributes.Contains(attribute.Name)
            // test html5 data- attributes
            || (AllowDataAttributes && attribute.Name != null && attribute.Name.StartsWith("data-", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Sanitizes the style.
    /// </summary>
    /// <param name="element">The element.</param>
    /// <param name="baseUrl">The base URL.</param>
    protected void SanitizeStyle(IElement element, string baseUrl)
    {
        // filter out invalid CSS declarations
        // see https://github.com/AngleSharp/AngleSharp/issues/101
        var attribute = element.GetAttribute(StyleAttributeName);
        if (attribute == null)
            return;

        var style = element.GetStyle();
        if (style == null)
        {
            element.RemoveAttribute(StyleAttributeName);
            return;
        }

        // Normalizing through the style object model would turn a shorthand that omits some of its
        // longhands ("font: 12px Arial") into those longhands with empty values, so a declaration
        // block that has such values is rebuilt from the recovered shorthands below instead.
        var normalized = !style.Any(s => string.IsNullOrEmpty(s.Value));
        if (normalized)
            element.SetAttribute(StyleAttributeName, style.ToCss(StyleFormatter));

        var styles = element.GetStyle();
        if (styles == null || styles.Length == 0)
        {
            // Nothing read back, so no declaration was checked: the normalized text written above
            // must not survive unchecked. An attribute that is empty at this point is left to the
            // attribute loop in SanitizeTag, which keeps it only if the input had it empty too.
            if (!string.IsNullOrEmpty(element.GetAttribute(StyleAttributeName)))
                element.RemoveAttribute(StyleAttributeName);

            return;
        }

        // The declarations that are about to be checked have to account for the whole attribute
        // text. They do not when the configured CSS parser does not read back its own
        // serialization: the text then also holds declarations that no rule was applied to, and
        // those are gone only if the block is rewritten from the checked declarations, so the
        // rewrite must not be skipped in that case. There is nothing to compare against where the
        // block was left unnormalized above, since its text is the author's rather than the object
        // model's; a declaration the parser drops outright is kept there as it was before.
        var complete = !normalized || styles.ToCss(StyleFormatter) == element.GetAttribute(StyleAttributeName);

        SanitizeStyleDeclaration(element, styles, baseUrl, inline: true, forceWrite: !complete);
    }

    /// <summary>
    /// Verify if the given CSS property name is allowed. By default this will
    /// check if the property is in the <see cref="AllowedCssProperties"/> set,
    /// or if the property is a custom property and <see cref="AllowCssCustomProperties"/> is true.
    /// </summary>
    /// <param name="propertyName">The name of the CSS property.</param>
    /// <returns>True if the property is allowed or not.</returns>
    protected virtual bool IsAllowedCssProperty(string propertyName)
    {
        return AllowedCssProperties.Contains(propertyName)
            || AllowCssCustomProperties && propertyName != null && propertyName.StartsWith("--");
    }

    /// <summary>
    /// Sanitizes a declaration block.
    /// </summary>
    /// <param name="element">The element the block belongs to: the one with the style attribute, or
    /// the style element whose style sheet the block is in.</param>
    /// <param name="styles">The declaration block.</param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against.</param>
    /// <param name="inline">Whether the block is the style attribute of <paramref name="element"/>,
    /// rather than that of a rule in a style sheet.</param>
    /// <param name="forceWrite">Whether to write the block back even if nothing in it changed.</param>
    private void SanitizeStyleDeclaration(IElement element, ICssStyleDeclaration styles, string baseUrl, bool inline = false, bool forceWrite = false)
    {
        var pending = GetPendingShorthands(styles);
        var covered = pending.Count == 0 ? null
            : new HashSet<string>(pending.SelectMany(p => p.Longhands), StringComparer.OrdinalIgnoreCase);

        var removeStyles = new List<Tuple<ICssProperty, RemoveReason>>();
        var setStyles = new Dictionary<string, string>();

        // Checks one declaration's value - whether it belongs to an ordinary property or is a
        // shorthand recovered from a pending-substitution value below - against the same rules:
        // is the property allowed, is the value free of disallowed constructs, and is every URL
        // in it acceptable. Reports what the caller should do, rather than mutating the removal/
        // set collections itself: keeping the mutation visible at the call site (instead of hidden
        // behind a closure) is also what it takes for static analysis to see that those collections
        // can end up non-empty below.
        (ICssProperty? RemoveProperty, RemoveReason RemoveReason, string? SetKey, string? SetValue) Evaluate(ICssProperty property, string rawName, string rawValue)
        {
            var key = DecodeCss(rawName);
            var val = DecodeCss(rawValue);

            if (!IsAllowedCssProperty(key))
                return (property, RemoveReason.NotAllowedStyle, null, null);

            var sanitized = SanitizeCssValue(element, val, baseUrl, out var reason);

            if (sanitized == null)
                return (property, reason, null, null);

            if (!IsSelfContainedValue(rawName, rawValue) || !IsSelfContainedCss(sanitized))
                return (property, RemoveReason.NotAllowedValue, null, null);

            if (sanitized != val)
            {
                return key != rawName
                    ? (property, RemoveReason.NotAllowedUrlValue, key, sanitized)
                    : (null, default, key, sanitized);
            }

            return (null, default, null, null);
        }

        foreach (var style in styles.Where(style => covered == null || !covered.Contains(style.Name)))
        {
            // The longhands of a pending-substitution shorthand carry no value of their own.
            // The shorthand that produced them is evaluated below instead.
            var (removeProperty, removeReason, setKey, setValue) = Evaluate(style, style.Name, style.Value);

            if (removeProperty != null)
                removeStyles.Add(new Tuple<ICssProperty, RemoveReason>(removeProperty, removeReason));

            if (setKey != null)
                setStyles[setKey] = setValue!;
        }

        // Values recovered from pending-substitution shorthands go through exactly the same checks.
        foreach (var (name, value, _) in pending)
        {
            var (removeProperty, removeReason, setKey, setValue) = Evaluate(new ShorthandProperty(name, value), name, value);

            if (removeProperty != null)
                removeStyles.Add(new Tuple<ICssProperty, RemoveReason>(removeProperty, removeReason));

            if (setKey != null)
                setStyles[setKey] = setValue!;
        }

        // A recovered shorthand is always written back so that the attribute is normalized like the
        // rest. So is a block whose caller found the attribute text to hold more than these
        // declarations: leaving it would leave the surplus unchecked.
        if (!forceWrite && pending.Count == 0 && removeStyles.Count == 0 && setStyles.Count == 0)
            return;

        var removedNames = new HashSet<string>();

        foreach (var style in removeStyles)
        {
            var e = new RemovingStyleEventArgs(element, style.Item1, style.Item2);
            OnRemovingStyle(e);

            if (!e.Cancel)
                removedNames.Add(style.Item1.Name);
        }

        // Rebuild the declaration list once instead of mutating it property by property:
        // AngleSharp.Css re-serializes the whole style attribute on every SetProperty/RemoveProperty call,
        // which is quadratic in the number of declarations.
        var declarations = new List<string>();
        var partial = covered != null && styles.Any(s => covered.Contains(s.Name) && !string.IsNullOrEmpty(s.Value));
        var written = pending.Count == 0 ? null : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var style in styles)
        {
            if (covered != null && covered.Contains(style.Name))
            {
                // Write the shorthand once, where its first longhand sits, so declaration order is
                // preserved. The longhands must not be written themselves: they serialize as
                // "background-image: " and the whole declaration would be lost on reparse.
                var (Name, Value, _) = pending.First(p => p.Longhands.Contains(style.Name));

                if (!written!.Add(Name))
                    continue;

                if (removedNames.Contains(Name))
                    continue;

                var value = setStyles.TryGetValue(DecodeCss(Name), out var newValue)
                    ? newValue
                    : Value;

                declarations.Add($"{Name}: {value}");

                continue;
            }

            if (removedNames.Contains(style.Name))
                continue;

            if (setStyles.TryGetValue(DecodeCss(style.Name), out var updatedValue))
                declarations.Add($"{style.Name}: {updatedValue}");
            else
                declarations.Add(style.ToCss());
        }

        var cssText = string.Join("; ", declarations);

        if (partial && inline)
        {
            // Assigning CssText would make the object model re-serialize the attribute, which
            // expands the partial shorthand into longhands again. A rule has nothing but its
            // CssText to write to; the empty longhands it ends up with are ignored by browsers.
            element.SetAttribute(StyleAttributeName, cssText);
        }
        else
        {
            styles.CssText = cssText;
        }
    }

    /// <summary>
    /// Applies the value level checks to a single declaration value.
    /// </summary>
    /// <param name="element">The element the declaration belongs to.</param>
    /// <param name="value">The decoded declaration value.</param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against.</param>
    /// <param name="reason">The reason the declaration has to be removed, if it has to be.</param>
    /// <returns>The value to keep, with any URLs rewritten, or <c>null</c> if the declaration must be removed.</returns>
    private string? SanitizeCssValue(IElement element, string value, string baseUrl, out RemoveReason reason)
    {
        if (CssExpression.IsMatch(value) || DisallowCssPropertyValue.IsMatch(value))
        {
            reason = RemoveReason.NotAllowedValue;
            return null;
        }

        reason = RemoveReason.NotAllowedUrlValue;

        // Matching runs against the original value so that the spacing between tokens is preserved
        // when the value is rebuilt below. Whitespace inside the URL itself is removed before
        // validation so constructs like url(java script:alert(1)) can't smuggle a disallowed scheme
        // past the check; the value written back is what SanitizeUrl returned, so what is validated
        // is what is emitted.
        //
        // Besides url(), a URL can also be written as a plain string argument of image-set() (and
        // its -webkit- alias) or image(); browsers load those just the same, so they go through the
        // same checks. Both are found by scanning the value the way a CSS tokenizer would: where a
        // URL ends has to be judged like a browser does, or the rest of it would end up outside the
        // url() when the value is rebuilt, and be read as further, unchecked declarations.
        //
        // A string can also reach one of those functions through a substitution function such as
        // var(): as its fallback, written inside it, or, where custom properties are allowed, as the
        // value of a custom property it references. A fallback is checked like a direct argument; a
        // reference can't be checked here, so the declaration is refused.
        var candidates = FindCssUrls(value, refuseReferences: AllowCssCustomProperties);

        // A malformed URL can't be told apart from the rest of the value reliably.
        if (candidates == null)
            return null;

        var urls = candidates
            .Select(u => (Candidate: u, Url: WhitespaceRegex.Replace(u.Url, string.Empty)))
            // An empty url() has nothing to resolve or to validate, leave it alone.
            .Where(u => u.Url.Length > 0)
            .Select(u => (u.Candidate, Url: SanitizeUrl(element, u.Url, baseUrl)))
            .ToList();

        if (urls.Count == 0)
            return value;

        if (urls.Any(u => u.Url == null))
            return null;

        var sb = new StringBuilder();
        var ix = 0;

        foreach (var (candidate, url) in urls)
        {
            sb.Append(value, ix, candidate.Index - ix);

            if (!candidate.IsUrlFunction)
            {
                AppendCssString(sb, url!, candidate.Quote);
            }
            else
            {
                sb.Append("url(");

                // Only a URL that needs no escaping can be written without quotes.
                if (candidate.Quote == '\0' && url!.All(c => c > ' ' && c != '\x7f' && !"'\"()\\".Contains(c)))
                    sb.Append(url);
                else
                    AppendCssString(sb, url!, candidate.Quote == '\0' ? '"' : candidate.Quote);

                sb.Append(')');
            }

            ix = candidate.Index + candidate.Length;
        }

        sb.Append(value, ix, value.Length - ix);

        return sb.ToString();
    }

    /// <summary>
    /// The CSS functions whose string arguments are URLs.
    /// </summary>
    private static readonly HashSet<string> CssStringUrlFunctions = new(StringComparer.OrdinalIgnoreCase)
    {
        "image-set", "-webkit-image-set", "image", "-webkit-image", "src",
    };

    /// <summary>
    /// The CSS functions whose string arguments are known not to become arguments of the function
    /// they are written in: <c>url()</c> is checked separately, <c>type()</c> holds a MIME type and
    /// the others are conditions of <c>if()</c>. Any other function may be a substitution function,
    /// i.e. be replaced by one of its own arguments (<c>var()</c>, <c>if()</c>, <c>random-item()</c>,
    /// custom functions etc.). Browsers keep adding those, so unknown functions are taken to be one.
    /// </summary>
    private static readonly HashSet<string> CssNonSubstitutionFunctions = new(StringComparer.OrdinalIgnoreCase)
    {
        "url", "type", "style", "supports", "media",
    };

    /// <summary>
    /// The substitution functions that stand for the value of a custom property.
    /// </summary>
    private static readonly HashSet<string> CssReferenceFunctions = new(StringComparer.OrdinalIgnoreCase)
    {
        "var", "inherit",
    };

    /// <summary>
    /// Determines whether a string written at this point ends up an argument of one of the
    /// <see cref="CssStringUrlFunctions"/>, i.e. whether one of them is open with no
    /// <see cref="CssNonSubstitutionFunctions"/> open inside it.
    /// </summary>
    private static bool IsInCssStringUrlFunction(List<string> functions)
    {
        for (var k = functions.Count - 1; k >= 0; k--)
        {
            if (CssStringUrlFunctions.Contains(functions[k]))
                return true;

            if (CssNonSubstitutionFunctions.Contains(functions[k]))
                return false;
        }

        return false;
    }

    /// <summary>
    /// Finds the URLs in a decoded CSS value: those in a <c>url()</c>, and the strings given as
    /// arguments to one of the <see cref="CssStringUrlFunctions"/>, directly or inside
    /// another function that may be substituted (e.g. as the fallback of a <c>var()</c>).
    /// </summary>
    /// <param name="value">The decoded declaration value.</param>
    /// <param name="refuseReferences">Whether a custom property reference (<c>var()</c>,
    /// <c>inherit()</c>) or a custom function inside one of those functions makes the value
    /// unacceptable, because what it stands for may be a URL string that was never checked as one.</param>
    /// <returns>Each URL's position (of the string including its quotes, or of the whole
    /// <c>url()</c>), its unescaped contents, its quote character (<c>'\0'</c> if it has none) and
    /// whether it is a <c>url()</c>; or <c>null</c> if a URL is malformed or a reference is
    /// refused.</returns>
    private static List<(int Index, int Length, string Url, char Quote, bool IsUrlFunction)>? FindCssUrls(string value, bool refuseReferences)
    {
        var result = new List<(int Index, int Length, string Url, char Quote, bool IsUrlFunction)>();

        // Fast path: there is no url(), and none of the functions can be present without "image" or "src".
        if (value.IndexOf("image", StringComparison.OrdinalIgnoreCase) < 0
            && value.IndexOf("src", StringComparison.OrdinalIgnoreCase) < 0
            && !CssUrl.IsMatch(value))
            return result;

        var functions = new List<string>();

        // Each branch leaves i on the last character it consumed; the increment at the end of
        // the loop body moves past it.
        var i = 0;

        while (i < value.Length)
        {
            var c = value[i];

            if (c == '\\')
            {
                i++;
            }
            else if (c == '"' || c == '\'')
            {
                var start = i;
                var sb = new StringBuilder();
                var terminated = false;

                i++;

                while (i < value.Length)
                {
                    var d = value[i];

                    if (d == '\\')
                    {
                        i = ReadCssStringEscape(value, i, sb);
                        continue;
                    }

                    if (d == c)
                    {
                        terminated = true;
                        break;
                    }

                    if (IsCssNewline(d))
                        break;

                    sb.Append(d);
                    i++;
                }

                if (IsInCssStringUrlFunction(functions))
                {
                    // Something that looks like url() inside a URL string is refused as well.
                    if (!terminated || CssUrl.IsMatch(value.Substring(start, i - start)))
                        return null;

                    result.Add((start, i - start + 1, sb.ToString(), c, false));
                }
            }
            else if (c == '(')
            {
                // Whitespace in front of the parenthesis is tolerated for url() only.
                var nameEnd = i;

                while (nameEnd > 0 && IsCssWhitespace(value[nameEnd - 1]))
                    nameEnd--;

                var name = ReadCssFunctionName(value, nameEnd);

                if (name.Length >= 3 && IsCssUrlFunctionName(name.Substring(name.Length - 3)))
                {
                    if (!ReadCssUrlFunction(value, i, out var end, out var url, out var quote))
                        return null;

                    result.Add((nameEnd - 3, end - (nameEnd - 3), url, quote, true));
                    i = end;
                    continue;
                }

                if (nameEnd != i)
                    name = string.Empty;

                if (refuseReferences
                    && (CssReferenceFunctions.Contains(name) || name.StartsWith("--", StringComparison.Ordinal))
                    && IsInCssStringUrlFunction(functions))
                {
                    return null;
                }

                functions.Add(name);
            }
            else if (c == ')' && functions.Count > 0)
            {
                functions.RemoveAt(functions.Count - 1);
            }

            i++;
        }

        return result;
    }

    /// <summary>
    /// Reads the argument of a <c>url()</c> the way a CSS tokenizer would: a quoted URL ends at the
    /// first matching quote that is not escaped, an unquoted one can't contain quotes, parentheses
    /// or whitespace unless they are escaped.
    /// </summary>
    /// <param name="s">The decoded declaration value.</param>
    /// <param name="open">The index of the opening parenthesis.</param>
    /// <param name="end">The index after the closing parenthesis.</param>
    /// <param name="url">The unescaped URL.</param>
    /// <param name="quote">The quote character, <c>'\0'</c> if the URL is not quoted.</param>
    /// <returns><c>false</c> if the <c>url()</c> is malformed. A missing closing parenthesis at the
    /// end of the value is not an error, an unterminated string is.</returns>
    private static bool ReadCssUrlFunction(string s, int open, out int end, out string url, out char quote)
    {
        var sb = new StringBuilder();
        var i = SkipCssWhitespace(s, open + 1);

        quote = i < s.Length && (s[i] == '"' || s[i] == '\'') ? s[i++] : '\0';

        var terminated = quote == '\0';

        while (i < s.Length)
        {
            var c = s[i];

            if (c == '\\')
            {
                i = ReadCssStringEscape(s, i, sb);
                continue;
            }

            if (quote != '\0')
            {
                if (c == quote)
                {
                    terminated = true;
                    i++;
                    break;
                }

                if (IsCssNewline(c))
                    break;
            }
            else if (c == ')' || c == '(' || c == '"' || c == '\'' || IsCssWhitespace(c))
            {
                // Anything but the end of the url() is caught by the check for it below.
                break;
            }

            sb.Append(c);
            i++;
        }

        i = SkipCssWhitespace(s, i);
        url = sb.ToString();
        end = Math.Min(i + 1, s.Length);

        return terminated && (i == s.Length || s[i] == ')');
    }

    private static int SkipCssWhitespace(string s, int i)
    {
        while (i < s.Length && IsCssWhitespace(s[i]))
            i++;

        return i;
    }

    /// <summary>
    /// Parses the hex digits of a CSS escape.
    /// </summary>
    private static int ParseCssHex(string s, int start, int length) =>
#if NET
        int.Parse(s.AsSpan(start, length), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
#else
        int.Parse(s.Substring(start, length), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
#endif

    /// <summary>
    /// Appends the character an escape inside a string stands for and returns the index of the
    /// first character after the escape.
    /// </summary>
    private static int ReadCssStringEscape(string s, int i, StringBuilder sb)
    {
        var j = i + 1;

        if (j >= s.Length)
            return j;

        var hexEnd = j;

        while (hexEnd < s.Length && hexEnd - j < 6 && Uri.IsHexDigit(s[hexEnd]))
            hexEnd++;

        if (hexEnd > j)
        {
            var codePoint = ParseCssHex(s, j, hexEnd - j);

            if (hexEnd < s.Length && IsCssWhitespace(s[hexEnd]))
                hexEnd += s[hexEnd] == '\r' && hexEnd + 1 < s.Length && s[hexEnd + 1] == '\n' ? 2 : 1;

            if (codePoint == 0 || codePoint > 0x10FFFF || (codePoint >= 0xD800 && codePoint <= 0xDFFF))
                codePoint = 0xFFFD;

            sb.Append(char.ConvertFromUtf32(codePoint));

            return hexEnd;
        }

        var e = s[j];

        // An escaped newline is a line continuation and stands for nothing.
        if (IsCssNewline(e))
            return e == '\r' && j + 1 < s.Length && s[j + 1] == '\n' ? j + 2 : j + 1;

        sb.Append(e);

        return j + 1;
    }

    /// <summary>
    /// Appends <paramref name="s"/> as a CSS string delimited by <paramref name="quote"/>.
    /// </summary>
    private static void AppendCssString(StringBuilder sb, string s, char quote)
    {
        sb.Append(quote);

        foreach (var c in s)
        {
            if (c == quote || c == '\\')
                sb.Append('\\').Append(c);
            else if (IsCssNewline(c))
                sb.Append('\\').Append(((int)c).ToString("x", CultureInfo.InvariantCulture)).Append(' ');
            else
                sb.Append(c);
        }

        sb.Append(quote);
    }

    /// <summary>
    /// Finds the declarations that the CSS object model refuses to expose through its longhands.
    /// </summary>
    /// <remarks>
    /// A shorthand whose value contains <c>var()</c> becomes a pending-substitution value: per the
    /// CSS custom properties spec its longhands serialize as the empty string, so the per-property
    /// checks would see nothing at all and the declaration would pass through unexamined. Recover
    /// the shorthand that produced those longhands, together with the text the author actually
    /// wrote, so it can be checked like any other value.
    /// </remarks>
    /// <param name="styles">The declaration block.</param>
    /// <returns>The recovered shorthands, empty if the block has none.</returns>
    private static List<(string Name, string Value, HashSet<string> Longhands)> GetPendingShorthands(ICssStyleDeclaration styles)
    {
        var pending = new List<(string, string, HashSet<string>)>();
        HashSet<string>? opaque = null;

        foreach (var style in styles.Where(s => string.IsNullOrEmpty(s.Value)))
        {
            (opaque ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase)).Add(style.Name);
        }

        // An empty longhand is not proof of a pending value on its own: "font: 12px/1.5 Arial"
        // leaves the sub-properties it omits empty as well. A shorthand that does not produce a
        // value of its own is weeded out below. A shorthand that does is kept even if only some of
        // its longhands are empty, because the object model serializes the longhands of a partial
        // shorthand as "font-weight: " and writing those out would corrupt the declaration.
        if (opaque == null)
            return pending;

        var present = new HashSet<string>(styles.Select(s => s.Name), StringComparer.OrdinalIgnoreCase);

        // A longhand can belong to more than one shorthand (border-top-color is reachable from
        // border, border-top and border-color). Take the widest shorthand the opaque longhands
        // fully cover first, then drop what it accounts for, so a narrower overlapping shorthand
        // cannot claim them as well and widen the declaration on the way out.
        var candidates = opaque
            .SelectMany(GetShorthands)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(name => (Name: name, Longhands: GetLonghands(name)))
            .OrderByDescending(c => c.Longhands.Count)
            .ToList();

        foreach (var (name, longhands) in candidates)
        {
            if (longhands.Count == 0 || !longhands.Any(opaque.Contains) || !longhands.All(present.Contains))
                continue;

            var value = styles.GetPropertyValue(name);

            // Only one of the candidates is the shorthand that was actually declared; the others
            // answer with the empty string.
            if (string.IsNullOrEmpty(value))
                continue;

            pending.Add((name, value, longhands));
            opaque.ExceptWith(longhands);
        }

        return pending;
    }

    /// <summary>
    /// Gets the shorthand properties a property is part of.
    /// </summary>
    private static string[] GetShorthands(string property) =>
        shorthandsOf.GetOrAdd(property, static p => declarationFactory.Create(p)?.Shorthands ?? []);

    /// <summary>
    /// Expands a property into the set of longhand properties it ultimately controls.
    /// </summary>
    private static HashSet<string> GetLonghands(string property) =>
        longhandsOf.GetOrAdd(property, static p =>
        {
            var longhands = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Expand(p, longhands, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
            return longhands;
        });

    private static void Expand(string property, HashSet<string> longhands, HashSet<string> visited)
    {
        if (!visited.Add(property))
            return;

        var children = declarationFactory.Create(property)?.Longhands;

        if (children == null || children.Length == 0)
        {
            longhands.Add(property);
            return;
        }

        foreach (var child in children)
            Expand(child, longhands, visited);
    }

    /// <summary>
    /// Stands in for a shorthand declaration that the CSS object model only exposes as a
    /// pending-substitution value, so that <see cref="RemovingStyle"/> reports the property the
    /// author wrote rather than one of the empty longhands it expands to.
    /// </summary>
    private sealed class ShorthandProperty(string name, string value) : ICssProperty
    {
        public string Name { get; } = name;
        public string Value { get; set; } = value;
        public bool IsImportant { get; set; }
        public ICssValue RawValue => null!;
        public bool IsInherited => false;
        public bool IsInitial => false;
        public bool IsAnimatable => false;
        public bool CanBeInherited => false;
        public bool IsShorthand => true;
        public ICssProperty Compute(ICssComputeContext context) => this;
        public void ToCss(TextWriter writer, IStyleFormatter formatter) =>
            writer.Write(formatter.Declaration(Name, Value, IsImportant));
    }

    /// <summary>
    /// Writes CSS through another formatter, leaving out the rules that are sanitized away and
    /// writing a <see cref="FilteredGroupingRule"/> or <see cref="FilteredStyleRule"/> in place of a
    /// rule some of whose rules are, so that a style sheet need not be changed rule by rule (see <see cref="SanitizeStyleSheet"/>).
    /// </summary>
    private sealed class CssRuleReplacementFormatter(IStyleFormatter inner, Dictionary<ICssRule, ICssRule?> replacements) : IStyleFormatter
    {
        public string Sheet(IEnumerable<IStyleFormattable> rules) => inner.Sheet(Replace(rules));
        public string BlockRules(IEnumerable<IStyleFormattable> rules) => inner.BlockRules(Replace(rules));
        public string Declaration(string name, string value, bool important) => inner.Declaration(name, value, important);
        public string BlockDeclarations(IEnumerable<IStyleFormattable> declarations) => inner.BlockDeclarations(declarations);
        public string Rule(string name, string value) => inner.Rule(name, value);
        public string Rule(string name, string prelude, string rules) => inner.Rule(name, prelude, rules);
        public string Comment(string data) => inner.Comment(data);

        private List<IStyleFormattable> Replace(IEnumerable<IStyleFormattable> rules)
        {
            // The list is handed to the inner formatter, not wrapped: it writes each rule with
            // itself, so a rule that has to know which formatter writes it (a comment rule does)
            // sees the one it would have seen otherwise.
            var result = new List<IStyleFormattable>();

            foreach (var rule in rules)
            {
                if (rule is ICssRule cssRule && replacements.TryGetValue(cssRule, out var replacement))
                {
                    if (replacement != null)
                        result.Add(replacement);
                }
                else
                {
                    result.Add(rule);
                }
            }

            return result;
        }
    }

    /// <summary>
    /// Writes nothing, but keeps the preludes of the rules it is given. A rule's contents are not
    /// looked at, so only the rule itself counts.
    /// </summary>
    private sealed class CssPreludeFormatter : IStyleFormatter
    {
        public List<string> Preludes { get; } = [];

        public string Sheet(IEnumerable<IStyleFormattable> rules) => string.Empty;
        public string BlockRules(IEnumerable<IStyleFormattable> rules) => string.Empty;
        public string Declaration(string name, string value, bool important) => string.Empty;
        public string BlockDeclarations(IEnumerable<IStyleFormattable> declarations) => string.Empty;
        public string Comment(string data) => string.Empty;

        public string Rule(string name, string value)
        {
            Preludes.Add(value);
            return string.Empty;
        }

        public string Rule(string name, string prelude, string rules) => Rule(name, prelude);
    }

    /// <summary>
    /// Stands in for a grouping rule (e.g. <c>@media</c>) or a <c>@keyframes</c> rule some of whose
    /// rules are left out when the style sheet is written. It exposes the rules that are kept, so a
    /// formatter that looks at them (e.g. to leave out empty rules) sees the rules that are written,
    /// and it writes the rule it stands in for through a <see cref="CssRuleReplacementFormatter"/>.
    /// It is only written, never changed.
    /// </summary>
    private sealed class FilteredGroupingRule(ICssRule rule, List<ICssRule> rules, Dictionary<ICssRule, ICssRule?> replacements)
        : ICssGroupingRule, ICssKeyframesRule
    {
        private readonly CssRuleSnapshot _rules = new(rules);

        public CssRuleType Type => rule.Type;
        public string CssText { get => this.ToCss(); set => throw new NotSupportedException(); }
        public ICssRule Parent => rule.Parent;
        public ICssStyleSheet Owner => rule.Owner;
        public ICssRuleList Rules => _rules;
        public string Name { get => (rule as ICssKeyframesRule)?.Name ?? string.Empty; set => throw new NotSupportedException(); }

        public void ToCss(TextWriter writer, IStyleFormatter formatter) =>
            rule.ToCss(writer, new CssRuleReplacementFormatter(formatter, replacements));

        public void SetParent(ICssRule parent) => throw new NotSupportedException();
        public void SetOwner(ICssStyleSheet sheet) => throw new NotSupportedException();
        public int Insert(string rule, int index) => throw new NotSupportedException();
        public void RemoveAt(int index) => throw new NotSupportedException();
        public void Add(string rule) => throw new NotSupportedException();
        public void Remove(string key) => throw new NotSupportedException();
        public ICssKeyframeRule Find(string key) => throw new NotSupportedException();
    }

    /// <summary>
    /// Stands in for a style rule some of whose nested rules are left out, like
    /// <see cref="FilteredGroupingRule"/> does for a grouping rule.
    /// </summary>
    private sealed class FilteredStyleRule(ICssStyleRule rule, List<ICssRule> rules, Dictionary<ICssRule, ICssRule?> replacements)
        : ICssStyleRule
    {
        private readonly CssRuleSnapshot _rules = new(rules);

        public CssRuleType Type => rule.Type;
        public string CssText { get => this.ToCss(); set => throw new NotSupportedException(); }
        public ICssRule Parent => rule.Parent;
        public ICssStyleSheet Owner => rule.Owner;
        public string SelectorText { get => rule.SelectorText; set => throw new NotSupportedException(); }
        public ICssStyleDeclaration Style => rule.Style;
        public ISelector Selector => rule.Selector;
        public ICssRuleList Rules => _rules;

        public void ToCss(TextWriter writer, IStyleFormatter formatter) =>
            rule.ToCss(writer, new CssRuleReplacementFormatter(formatter, replacements));

        public bool TryMatch(IElement element, IElement? scope, out Priority specificity) =>
            rule.TryMatch(element, scope, out specificity);

        public void SetParent(ICssRule parent) => throw new NotSupportedException();
        public void SetOwner(ICssStyleSheet sheet) => throw new NotSupportedException();
    }

    /// <summary>
    /// A rule list over a list of rules.
    /// </summary>
    private sealed class CssRuleSnapshot(List<ICssRule> rules) : ICssRuleList
    {
        public ICssRule this[int index] => rules[index];
        public int Length => rules.Count;
        public IEnumerator<ICssRule> GetEnumerator() => rules.GetEnumerator();
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => rules.GetEnumerator();
    }

    /// <summary>
    /// Compares objects by reference.
    /// </summary>
    private sealed class ReferenceComparer<T> : IEqualityComparer<T> where T : class
    {
        public static readonly ReferenceComparer<T> Instance = new();
        public bool Equals(T? x, T? y) => ReferenceEquals(x, y);
        public int GetHashCode(T obj) => System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(obj);
    }

    /// <summary>
    /// Characters whose escapes are kept as escapes when decoding CSS: decoding them would give
    /// them a syntactic meaning (opening or closing a string, a block, a function, a comment) that
    /// they don't have in the source, so the decoded text would no longer tokenize like the
    /// original does in a browser.
    /// </summary>
    private const string CssKeptEscapedChars = "'\"{};:()#*\\";

    /// <summary>
    /// Decodes CSS Unicode escapes and removes comments.
    /// </summary>
    /// <remarks>
    /// The input is scanned the way a CSS tokenizer would: comments are only recognized outside
    /// strings and unquoted <c>url()</c> tokens, and an escape that decodes to a character with
    /// syntactic meaning (a quote, a backslash, a parenthesis, a newline, ...) is kept escaped.
    /// Otherwise a <c>/*</c> inside one string and a <c>*/</c> inside another would hide whatever is
    /// in between from the checks, and an escaped quote would shift where strings start and end.
    /// </remarks>
    /// <param name="css">The CSS string.</param>
    /// <returns>The decoded CSS string.</returns>
    protected static string DecodeCss(string css)
    {
        if (css.IndexOf('\\') < 0 && css.IndexOf("/*", StringComparison.Ordinal) < 0)
            return css;

        var sb = new StringBuilder(css.Length);
        var quote = '\0';
        var inUrl = false;

        for (var i = 0; i < css.Length;)
        {
            var c = css[i];

            if (c == '\\')
            {
                i = AppendCssEscape(css, i, sb);
                continue;
            }

            if (quote != '\0')
            {
                if (c == quote || IsCssNewline(c))
                    quote = '\0';
            }
            else if (inUrl)
            {
                if (c == ')')
                    inUrl = false;
            }
            else if (c == '/' && i + 1 < css.Length && css[i + 1] == '*')
            {
                var end = css.IndexOf("*/", i + 2, StringComparison.Ordinal);

                // An unterminated comment runs to the end of the input.
                if (end < 0)
                    break;

                i = end + 2;
                continue;
            }
            else if (c == '"' || c == '\'')
            {
                quote = c;
            }
            else if (c == '(' && IsUnquotedCssUrl(sb, css, i))
            {
                inUrl = true;
            }

            sb.Append(c);
            i++;
        }

        return sb.ToString();
    }

    /// <summary>
    /// Appends the decoded form of the escape starting at <paramref name="i"/> and returns the
    /// index of the first character after it.
    /// </summary>
    private static int AppendCssEscape(string css, int i, StringBuilder sb)
    {
        var j = i + 1;

        if (j >= css.Length)
        {
            sb.Append('\\');
            return j;
        }

        var hexEnd = j;

        while (hexEnd < css.Length && hexEnd - j < 6 && Uri.IsHexDigit(css[hexEnd]))
            hexEnd++;

        if (hexEnd > j)
        {
            var codePoint = ParseCssHex(css, j, hexEnd - j);

            // A single whitespace character (CR LF counting as one) terminates the escape.
            if (hexEnd < css.Length && IsCssWhitespace(css[hexEnd]))
                hexEnd += css[hexEnd] == '\r' && hexEnd + 1 < css.Length && css[hexEnd + 1] == '\n' ? 2 : 1;

            if (codePoint == 0 || codePoint > 0x10FFFF || (codePoint >= 0xD800 && codePoint <= 0xDFFF))
                codePoint = 0xFFFD;

            if (codePoint > 0xFFFF)
                sb.Append(char.ConvertFromUtf32(codePoint));
            else
                AppendDecodedCssChar(sb, (char)codePoint, css, hexEnd);

            return hexEnd;
        }

        var e = css[j];

        if (IsCssNewline(e))
        {
            // An escaped newline (a line continuation inside a string) is left as written.
            sb.Append('\\').Append(e);
            j++;

            if (e == '\r' && j < css.Length && css[j] == '\n')
                sb.Append(css[j++]);

            return j;
        }

        AppendDecodedCssChar(sb, e, css, j + 1);

        return j + 1;
    }

    private static void AppendDecodedCssChar(StringBuilder sb, char c, string css, int next)
    {
        if (CssKeptEscapedChars.Contains(c))
            sb.Append('\\').Append(c);
        else if (IsCssNewline(c))
            sb.Append('\\').Append(((int)c).ToString("x", CultureInfo.InvariantCulture)).Append(' ');
        // A decoded slash right before an asterisk would read as the start of a comment.
        else if (c == '/' && next < css.Length && css[next] == '*')
            sb.Append(@"\/");
        else
            sb.Append(c);
    }

    private static bool IsCssNewline(char c) => c == '\n' || c == '\r' || c == '\f';

    private static bool IsCssWhitespace(char c) => c == ' ' || c == '\t' || IsCssNewline(c);

    private static bool IsCssIdentChar(char c) => c >= 0x80 || char.IsLetterOrDigit(c) || c == '-' || c == '_';

    /// <summary>
    /// Determines whether the name in front of a parenthesis (the end of <paramref name="name"/>)
    /// is <c>url</c>, the same lookalike characters accepted as <see cref="CssUrl"/> does.
    /// </summary>
    private static bool IsCssUrlFunctionName(string name) =>
        name.Length == 3
        && (name[0] == 'u' || name[0] == 'U')
        && (name[1] == 'r' || name[1] == 'R' || name[1] == 'ʀ')
        && (name[2] == 'l' || name[2] == 'L' || name[2] == 'ʟ');

    /// <summary>
    /// Reads the identifier that ends right before <paramref name="end"/>.
    /// </summary>
    private static string ReadCssFunctionName(string s, int end)
    {
        var start = end;

        while (start > 0 && IsCssIdentChar(s[start - 1]))
            start--;

        return s.Substring(start, end - start);
    }

    /// <summary>
    /// Determines whether the parenthesis at <paramref name="i"/> opens an unquoted <c>url()</c>
    /// token, whose contents are taken literally rather than tokenized.
    /// </summary>
    /// <param name="decoded">The text in front of the parenthesis, with its escapes resolved.</param>
    /// <param name="css">The CSS.</param>
    /// <param name="i">The index of the parenthesis.</param>
    /// <param name="lookalikes">Whether to accept the lookalike characters <see cref="CssUrl"/>
    /// does, which browsers don't.</param>
    private static bool IsUnquotedCssUrl(StringBuilder decoded, string css, int i, bool lookalikes = true)
    {
        var n = decoded.Length;

        if (n < 3 || (n > 3 && IsCssIdentChar(decoded[n - 4])))
            return false;

        var name = decoded.ToString(n - 3, 3);

        if (!(lookalikes ? IsCssUrlFunctionName(name) : name.Equals("url", StringComparison.OrdinalIgnoreCase)))
            return false;

        var j = i + 1;

        while (j < css.Length && IsCssWhitespace(css[j]))
            j++;

        return j < css.Length && css[j] != '"' && css[j] != '\'';
    }

    private static readonly Regex SchemeRegex = new(@"^([^\/#]*?)(?:\:|&#0*58|&#x0*3a)", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>
    /// Tries to create a safe <see cref="Iri"/> object from a string.
    /// </summary>
    /// <param name="url">The URL.</param>
    /// <returns>The <see cref="Iri"/> object or null if no safe <see cref="Iri"/> can be created.</returns>
    protected Iri? GetSafeIri(string url)
    {
        url = url.TrimStart();

        var schemeMatch = SchemeRegex.Match(url);

        if (schemeMatch.Success)
        {
            var scheme = schemeMatch.Groups[1].Value;
            return AllowedSchemes.Contains(scheme, StringComparer.OrdinalIgnoreCase) ? new Iri(url, scheme) : null;
        }

        return new Iri(url);
    }

    /// <summary>
    /// Sanitizes a URL.
    /// </summary>
    /// <param name="element">The tag containing the URL being sanitized.</param>
    /// <param name="url">The URL.</param>
    /// <param name="baseUrl">The base URL relative URLs are resolved against (empty or null for no resolution).</param>
    /// <returns>The sanitized URL or <c>null</c> if no safe URL can be created.</returns>
    protected virtual string? SanitizeUrl(IElement element, string url, string baseUrl)
    {
        var iri = GetSafeIri(url);

        if (iri != null && !iri.IsAbsolute && !string.IsNullOrEmpty(baseUrl))
        {
            // resolve relative URI
            if (Uri.TryCreate(baseUrl, UriKind.Absolute, out Uri? baseUri))
            {
                try
                {
                    var resolvedUri = new Uri(baseUri, iri.Value);

                    if (!AllowedSchemes.Contains(resolvedUri.Scheme, StringComparer.OrdinalIgnoreCase))
                    {
                        iri = null;
                    }
                    else
                    {
                        var sanitizedUrl = resolvedUri.AbsoluteUri;
                        var ev = new FilterUrlEventArgs(element, url, sanitizedUrl);

                        OnFilteringUrl(ev);

                        return ev.SanitizedUrl;
                    }
                }
                catch (UriFormatException)
                {
                    iri = null;
                }
            }
            else iri = null;
        }

        var e = new FilterUrlEventArgs(element, url, iri?.Value);
        OnFilteringUrl(e);

        return e.SanitizedUrl;
    }

    /// <summary>
    /// The number of children above which a parent's child list is rebuilt in one pass rather
    /// than edited node by node. See <see cref="SetChildNodes"/> for why the two differ, and
    /// <see cref="RemoveTags"/> for what the rebuild replaces.
    /// </summary>
    /// <remarks>
    /// Node by node is cheaper while the list is short - it touches only the nodes that go,
    /// where a rebuild detaches and reattaches every sibling - and only becomes quadratic once
    /// the list is long. The threshold keeps ordinary documents, whose elements have a handful
    /// of children each, on exactly the path they took before, and is deliberately far below
    /// the point where the quadratic term is measurable.
    /// </remarks>
    private const int WideParentThreshold = 32;

    /// <summary>
    /// Removes the given tags from the document, or unwraps them if <see cref="KeepChildNodes"/>
    /// is set, raising <see cref="RemovingTag"/> for each one first.
    /// </summary>
    /// <param name="tags">The tags to be removed, in document order.</param>
    /// <remarks>
    /// <para>
    /// Removing them one at a time is quadratic on wide input, so the decisions are taken first
    /// and the structural changes are then applied one parent at a time. <see cref="RemovingTag"/>
    /// is still raised for every tag, in document order, and can still cancel; the one change a
    /// handler can observe is that it now runs before any tag has actually been removed, so the
    /// tree it inspects is the one the sanitizer started with.
    /// </para>
    /// <para>
    /// Parents are handled deepest first, which is what keeps the rebuild fast rather than what
    /// makes it correct: each tag is unwrapped or removed through whatever parent it has at the
    /// time, so any order produces the same tree. Taking an ancestor first is what costs. With
    /// <see cref="KeepChildNodes"/> set, rebuilding a wide parent promotes the children of the
    /// removed tags into it, so a tag that was about to be unwrapped out of one of those removed
    /// tags is now a child of the wide parent while the group it was collected under has been
    /// emptied. Its group then measures as narrow, takes the node-by-node path, and pays the
    /// scan it was grouped to avoid - 500 wide parents of 500 children each took 152 s that way
    /// against 0.6 s deepest first. Going bottom-up means every parent is rebuilt while its own
    /// child list is still the one its group was built from.
    /// </para>
    /// </remarks>
    private void RemoveTags(List<IElement> tags)
    {
        if (tags.Count == 0) return;

        var removing = new HashSet<IElement>();

        foreach (var tag in tags)
        {
            var e = new RemovingTagEventArgs(tag, RemoveReason.NotAllowedTag);
            OnRemovingTag(e);

            if (!e.Cancel)
                removing.Add(tag);
        }

        if (removing.Count == 0) return;

        // Deepest parent first, so that every parent is rebuilt while its child list is still
        // the one its group was built from; see the remarks for what taking an ancestor first
        // costs. Groups at equal depth are independent - neither can be an ancestor of the other -
        // so their relative order does not matter.
        var groups = removing
            .Where(t => t.Parent is not null)
            .GroupBy(t => t.Parent!)
            .OrderByDescending(g => Depth(g.Key));

        foreach (var group in groups)
        {
            var parent = group.Key;

            // Without KeepChildNodes a removed tag takes its whole subtree with it, so a group
            // sitting inside another removed tag has nothing left to do.
            if (!KeepChildNodes && HasRemovedAncestor(parent, removing)) continue;

            if (parent.ChildNodes.Length <= WideParentThreshold)
            {
                foreach (var tag in group)
                {
                    if (KeepChildNodes && tag.HasChildNodes)
                        tag.Replace([.. tag.ChildNodes]);
                    else
                        tag.Remove();
                }

                continue;
            }

            var keep = new List<INode>(parent.ChildNodes.Length);

            foreach (var child in parent.ChildNodes)
            {
                if (child is IElement element && removing.Contains(element))
                {
                    if (KeepChildNodes)
                        keep.AddRange(element.ChildNodes);
                }
                else
                {
                    keep.Add(child);
                }
            }

            SetChildNodes(parent, keep);
        }
    }

    /// <summary>
    /// Replaces a node's children with the given sequence in a single pass.
    /// </summary>
    /// <param name="parent">The node whose children are replaced.</param>
    /// <param name="keep">The nodes to have as children, in order. May contain nodes that are
    /// currently children of <paramref name="parent"/> or of one of its children.</param>
    /// <remarks>
    /// <para>
    /// AngleSharp locates a child inside its parent through <c>NodeList.Index</c>, which answers
    /// from an index hint carried on the node and otherwise scans the child list from the front.
    /// The hint is only stored for the first <see cref="ushort.MaxValue"/> positions and goes
    /// stale as soon as the list changes, so each edit costs a scan proportional to the node's
    /// position and a run of edits over one long child list is quadratic.
    /// </para>
    /// <para>
    /// Emptying the list front to back avoids that entirely, because the node being removed is
    /// always the one at index 0, and reattaching the survivors afterwards never scans, because
    /// each of them is already detached. Detaching a node from its parent does not disturb its
    /// own children, so an unwrapped element's children can be handed over this way too.
    /// </para>
    /// <para>
    /// Not AngleSharp's own <c>ReplaceChildren</c>: that builds a fragment by appending the
    /// survivors, and each append detaches one from a parent that still holds everything else,
    /// which is the quadratic scan again. It is only fast when the nodes being appended come
    /// from somewhere other than the parent being rebuilt.
    /// </para>
    /// </remarks>
    private static void SetChildNodes(INode parent, IList<INode> keep)
    {
        foreach (var child in parent.ChildNodes.ToArray())
            parent.RemoveChild(child);

        foreach (var child in keep)
            parent.AppendChild(child);
    }

    /// <summary>
    /// Gets the number of ancestors a node has.
    /// </summary>
    private static int Depth(INode node)
    {
        var depth = 0;

        for (var parent = node.Parent; parent is not null; parent = parent.Parent)
            depth++;

        return depth;
    }

    /// <summary>
    /// Determines whether a node is a descendant of any element in <paramref name="removing"/>.
    /// </summary>
    private static bool HasRemovedAncestor(INode node, HashSet<IElement> removing)
    {
        for (var parent = node; parent is not null; parent = parent.Parent)
        {
            if (parent is IElement element && removing.Contains(element))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Removes an attribute from the document.
    /// </summary>
    /// <param name="tag">Tag the attribute belongs to.</param>
    /// <param name="attribute">Attribute to be removed.</param>
    /// <param name="reason">Reason for removal.</param>
    private void RemoveAttribute(IElement tag, IAttr attribute, RemoveReason reason)
    {
        var e = new RemovingAttributeEventArgs(tag, attribute, reason);
        OnRemovingAttribute(e);

        if (!e.Cancel)
            tag.RemoveAttribute(attribute.Name);
    }

    /// <summary>
    /// Removes an at-rule from the document.
    /// </summary>
    /// <param name="tag">Tag the style belongs to.</param>
    /// <param name="rule">Rule to be removed.</param>
    /// <returns><c>true</c>, if the rule can be removed; <c>false</c>, otherwise.</returns>
    private bool RemoveAtRule(IElement tag, ICssRule rule)
    {
        var e = new RemovingAtRuleEventArgs(tag, rule);
        OnRemovingAtRule(e);

        return !e.Cancel;
    }

    /// <summary>
    /// The ASCII whitespace characters that separate tokens in a <c>class</c> attribute.
    /// </summary>
    private static readonly char[] ClassSeparators = [' ', '\t', '\n', '\f', '\r'];

    /// <summary>
    /// Returns <see cref="AllowedClasses"/> as a set that matches class names case-sensitively.
    /// </summary>
    /// <remarks>
    /// Class names are case-sensitive. <see cref="AllowedClasses"/> may have been created with a
    /// case-insensitive comparer (e.g. from <see cref="HtmlSanitizerOptions"/>), but matching has always
    /// been ordinal, so an ordinal copy is used in that case.
    /// </remarks>
    private ISet<string> GetOrdinalAllowedClasses()
    {
        if (AllowedClasses is HashSet<string> set
            && (set.Comparer == EqualityComparer<string>.Default || set.Comparer == StringComparer.Ordinal))
        {
            return set;
        }

        return new HashSet<string>(AllowedClasses, StringComparer.Ordinal);
    }

    /// <summary>
    /// Removes CSS classes that are not allowed from a <c>class</c> attribute.
    /// </summary>
    /// <remarks>
    /// The attribute value is scanned once and rewritten at most once. Using <see cref="IElement.ClassList"/>
    /// here is quadratic in the number of classes.
    /// </remarks>
    /// <param name="tag">Tag the class attribute belongs to.</param>
    /// <param name="attribute">The class attribute.</param>
    /// <param name="allowedClasses">The allowed classes, matched case-sensitively.</param>
    private void SanitizeClassAttribute(IElement tag, IAttr attribute, ISet<string> allowedClasses)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var kept = new List<string>();
        var removedAny = false;

        foreach (var cssClass in attribute.Value.Split(ClassSeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            if (!seen.Add(cssClass))
                continue;

            if (!allowedClasses.Contains(cssClass))
            {
                var e = new RemovingCssClassEventArgs(tag, cssClass, RemoveReason.NotAllowedCssClass);
                OnRemovingCssClass(e);

                if (!e.Cancel)
                {
                    removedAny = true;
                    continue;
                }
            }

            kept.Add(cssClass);
        }

        if (kept.Count == 0)
        {
            if (removedAny)
                tag.SetAttribute(attribute.Name, string.Empty);

            RemoveAttribute(tag, attribute, RemoveReason.ClassAttributeEmpty);
        }
        else if (removedAny)
        {
            tag.SetAttribute(attribute.Name, string.Join(" ", kept));
        }
    }
}
