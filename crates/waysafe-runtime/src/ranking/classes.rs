//! What each kind of weakness looks like in source code, in any language: the operations
//! that it needs, and the words that programmers use around it.

use std::sync::LazyLock;

use regex::Regex;

pub struct Class {
    pub id: &'static str,
    /// CWE numbers.
    pub cwes: &'static [u32],
    /// Operations that this weakness needs, as a pattern for one line.
    operations: &'static str,
    /// Parts of names that are typical for the code in question.
    pub strong: &'static str,
    /// Parts of names that are common elsewhere too.
    pub weak: &'static str,
}

impl Class {
    pub fn operation(&self) -> &'static Regex {
        static ALL: LazyLock<Vec<Regex>> = LazyLock::new(|| {
            CLASSES.iter().map(|c| Regex::new(c.operations).expect("a valid pattern")).collect()
        });
        let at = CLASSES.iter().position(|c| c.id == self.id).expect("one of the list");
        &ALL[at]
    }

    /// The kinds that belong to these CWE numbers.
    pub fn of(cwes: &[u32]) -> Vec<&'static Self> {
        CLASSES.iter().filter(|c| c.cwes.iter().any(|cwe| cwes.contains(cwe))).collect()
    }
}

/// Where data from outside comes in.
pub static INPUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:req|request|ctx|context|c|r)\.(?:body|query|params?|headers?|cookies?|form|files?|url|path|args|values|",
        r"Body|URL|Header|Form\w*|Param\w*|Query\w*|Bind\w*|PostForm\w*|Cookie\w*|Host|RequestURI|",
        r"get(?:Parameter|Header|InputStream|QueryString|PathInfo|Cookies|RequestURI|Reader|Part)\w*)\b",
        r"|\*http\.Request|HttpServletRequest|IncomingMessage|ServerHttpRequest",
        r"|@(?:RequestParam|PathVariable|RequestBody|RequestHeader|QueryParam|PathParam|HeaderParam|FormParam|CookieParam)",
        r"|sys\.argv|process\.argv|os\.Args|\bstdin\b|io\.Reader|InputStream\b|net\.Conn|\[\]byte|&\[u8\]|&str\b",
        r"|\.Unmarshal\(|json\.loads?\(|JSON\.parse\(|\.recv\(|\.ReadFrom\(|\.readLine\("
    ))
    .expect("a valid pattern")
});

pub static CLASSES: &[Class] = &[
    Class {
        id: "command",
        cwes: &[77, 78, 88, 74],
        operations: r#"exec\.Command|os\.system|os\.popen|subprocess\.|child_process|\bexec(?:File)?(?:Sync)?\(|\bspawn(?:Sync)?\(|getRuntime\(\)|ProcessBuilder|Command::new|shell_exec|proc_open|\bpopen\(|shell\s*[:=]\s*[Tt]rue|["'](?:sh|bash|cmd|/bin/sh|/bin/bash)["']"#,
        strong: "command cmd shell exec execute spawn subprocess",
        weak: "arg args argument process run runner script git hook editor option flag ssh launch open platform binary",
    },
    Class {
        id: "sql",
        cwes: &[89, 90, 564, 943, 74],
        operations: r#"(?i)(?:select|insert\s+into|update|delete\s+from|where|order\s+by|group\s+by|alter|create|drop|like)\b[^"'`]*["'`]\s*(?:\+|%|\.\s*format|\|\|)|(?:select|insert|update|delete|where|order by)\b.*(?:\$\{|%s|%v|\{\w*\})|\.(?:raw|query|execute|rawQuery|createQuery|createNativeQuery|whereRaw|orderByRaw|literal)\(|sprintf\(|ldap|search_s\("#,
        strong: "sql query quote escape statement ldap clause identifier dialect",
        weak: "filter where order column table literal expression builder append select insert update sort placeholder param value database db jdbc search field",
    },
    Class {
        id: "code",
        cwes: &[94, 95, 96, 97, 98, 470, 913, 917, 1336, 74, 693, 265, 749],
        operations: r#"\beval\(|new Function\(|\bvm\.|runIn\w*Context|\bexec\(|\bcompile\(|Class\.forName|getMethod\(|\.invoke\(|importlib|__import__|ScriptEngine|parseExpression|SpelExpression|Ognl|from_string|Environment\(|template\.(?:New|Must)|\.render\w*\(|\.Funcs\(|require\(\w|__globals__|getattr\(|\blambda\b|loadClass|\bnew\s+\w*(?:Engine|Interpreter|Compiler)"#,
        strong: "eval evaluate evaluator expression template sandbox script render engine interpolate interpolation",
        weak: "compile compiler macro lambda reflect class loader function context helper block parse import module attribute builtin interpreter dynamic security",
    },
    Class {
        id: "path",
        cwes: &[
            22, 23, 24, 25, 26, 27, 28, 29, 35, 36, 41, 59, 61, 73, 363, 377, 378, 379, 426, 427, 434, 538,
            552, 641,
        ],
        operations: r#"filepath\.\w+|path\.(?:join|resolve|normalize|Join|Clean)|os\.path\.|Paths?\.(?:get|of)\(|new File\(|os\.(?:Open|Create|OpenFile|Mkdir\w*|Remove\w*|Symlink|Readlink|WriteFile|ReadFile|Rename|Lstat|Stat|Link|Chmod|Chown|TempDir|makedirs|remove|symlink|rename)|\bopen\(|\bfs\.\w+\(|fs::\w+|File::(?:open|create)|PathBuf|send_?[Ff]ile|send_from_directory|extract(?:all)?\(|ZipEntry|TarArchiveEntry|getNext\w*Entry|(?:tar|zip)\.(?:New|Open)\w+|\.Name\b.*(?:Join|join)|mktemp|tempfile|createTemp\w+|FileOutputStream|ioutil\.\w+|transferTo\(|getOriginalFilename"#,
        strong: "path file filename extract archive zip tar unzip untar unpack symlink directory dir upload static traversal",
        weak: "link download serve root base prefix join resolve normalize clean temp tmp entry folder include asset resource storage local copy mount volume template write save",
    },
    Class {
        id: "xss",
        cwes: &[79, 80, 81, 83, 84, 85, 87, 116, 138, 150, 451, 692, 1021, 74, 76],
        operations: r#"innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write|insertAdjacentHTML|template\.(?:HTML|JS|URL)\(|Markup\(|mark_safe|\|\s*safe|\{\{\{|<%-|(?i:escape_?(?:html|xml|js)?)\(|html\.\w+|res\.(?:send|write|end)\(|out\.print|text/html|v-html|createElement|setAttribute|\.html\(|<\w+[^>]*(?:\$\{|%s|"\s*\+)|javascript:|sanitiz"#,
        strong: "html escape sanitize sanitizer markdown render svg xss",
        weak: "script attribute attr tag template href link url content dom widget text title view page output format encode encoder element node print message label editor token",
    },
    Class {
        id: "ssrf",
        cwes: &[918, 441, 610, 611, 827],
        operations: r#"http\.(?:Get|Post|NewRequest\w*|Client|request|get)\b|requests\.\w+|\bfetch\(|axios|urlopen|HttpClient|openConnection|openStream|new URL\(|url\.(?:Parse|parse)|reqwest|net\.Dial\w*|curl_|\bgot\(|httpx|aiohttp|RestTemplate|WebClient"#,
        strong: "url uri fetch proxy webhook remote ssrf",
        weak: "host request download client redirect image import http resolver ip address endpoint callback upstream load external parse",
    },
    Class {
        id: "redirect",
        cwes: &[601],
        operations: r#"(?i)redirect|["']location["']|url\.parse|new url\(|startswith\("#,
        strong: "redirect location",
        weak: "next return url callback host login logout uri path referer referrer slash static normalize",
    },
    Class {
        id: "deserialization",
        cwes: &[502, 915, 470],
        operations: r#"pickle|yaml\.(?:load|unsafe_load|full_load)|Yaml\(|readObject|ObjectInputStream|unserialize|Marshal\.load|XStream|[dD]efaultTyping|jsonpickle|torch\.load|joblib|\bdill\b|marshal\.loads|resolveClass|Class\.forName|fromXML|JsonTypeInfo|TypeReference|autoType|__reduce__|cloudpickle|deserialize\w*\("#,
        strong: "deserialize deserializer deserialization serialize serializer serialization pickle unpickle yaml marshal unmarshal codec",
        weak: "load loader object input stream class type decode decoder blacklist whitelist allow deny filter model checkpoint weights json xml typed resolver message cache session reader",
    },
    Class {
        id: "xml",
        cwes: &[611, 776, 827, 91, 643, 652],
        operations: r#"DocumentBuilder|SAXParser|SAXReader|SAXBuilder|XMLInputFactory|XMLReader|TransformerFactory|SchemaFactory|XPath|etree|xml\.(?:sax|dom|etree|NewDecoder|Unmarshal)|lxml|setFeature|setExpandEntityReferences|resolveEntity|Unmarshaller|libxml|DOMParser|simplexml|minidom|DOCTYPE|ENTITY"#,
        strong: "xml sax dom dtd entity xslt xpath schema transformer",
        weak: "parser parse document builder factory reader soap svg stylesheet unmarshal input source stream resolver import converter",
    },
    Class {
        id: "access",
        cwes: &[
            250, 266, 267, 268, 269, 270, 271, 272, 273, 274, 276, 277, 278, 279, 280, 281, 282, 283, 284,
            285, 286, 287, 288, 289, 290, 291, 302, 303, 304, 305, 306, 307, 308, 384, 425, 566, 602, 613,
            620, 639, 640, 648, 653, 668, 669, 732, 862, 863, 1220, 1390, 15, 288, 836, 842, 693,
        ],
        operations: r#"(?i)\b(?:is|has|can|check|verify|require|allow|deny|ensure|assert|validate)_?\w*(?:auth|perm|role|access|admin|owner|login|scope|grant|polic|user|priv|token)\w*\(|unauthorized|forbidden|permission_?denied|access_?denied|\b40[13]\b|@(?:preauthorize|secured|rolesallowed|login_required|permission)|authoriz|authenticat|impersonat|setuid|setgid|\b0o?[0-7]{3}\b|privileged|capabilit"#,
        strong: "auth authn authz authorize authorizer authentication authenticate authenticator authorization permission permissions role rbac acl access policy login token session jwt oauth oidc saml password admin privilege privileged",
        weak: "user owner tenant namespace scope verify middleware identity credential claims guard grant impersonate principal group filter security account interceptor handler controller secret cluster project allow deny check rule basic ldap webhook admission route",
    },
    Class {
        id: "request-origin",
        cwes: &[352, 346, 565, 614, 784, 942, 1004, 1275, 1385, 350],
        operations: r#"(?i)csrf|xsrf|same_?site|access-control-allow|["']origin["']|set_?cookie|allow_?origin|checkorigin|\bcors\b|referer"#,
        strong: "csrf xsrf cors origin cookie session websocket",
        weak: "samesite referer header token middleware method post form state request security filter config upgrade graphql host oauth callback login",
    },
    Class {
        id: "crypto",
        cwes: &[
            203, 208, 294, 295, 296, 297, 298, 299, 310, 311, 319, 320, 321, 322, 323, 324, 325, 326, 327,
            328, 329, 330, 331, 335, 336, 337, 338, 340, 345, 347, 349, 353, 354, 385, 757, 759, 760, 780,
            798, 916, 1240, 1241, 1254, 649,
        ],
        operations: r#"InsecureSkipVerify|verify\s*=\s*False|checkServerTrusted|HostnameVerifier|rejectUnauthorized|VerifyPeerCertificate|x509|crypto[/.]|MessageDigest|Cipher|Signature|create(?:Verify|Hmac|Hash|Sign)|(?i:hmac)|\.[vV]erify\w*\(|ConstantTimeCompare|timingSafeEqual|compare_digest|math/rand|Math\.random|random\.|(?i:\bmd5\b|\bsha1\b|ecdsa|\brsa\b|ed25519)|jwt\.\w+|SecureRandom|bcrypt|tls\.Config|SSLContext"#,
        strong: "verify verifier signature sign signer certificate cert tls ssl crypto cipher encrypt decrypt hmac digest jwt jwk jwe jws nonce ecdsa rsa ed25519 curve x509 pki",
        weak: "key hash random trust chain issuer algorithm alg padding mac compare constant secret seed iv hostname token block scalar point proof root checksum attestation password validate ca pem header payload config client transport",
    },
    Class {
        id: "leak",
        cwes: &[
            117, 200, 201, 202, 209, 210, 211, 212, 213, 214, 215, 226, 256, 257, 260, 312, 313, 314, 315,
            316, 317, 318, 359, 402, 497, 522, 523, 524, 525, 526, 532, 538, 540, 548, 598, 921, 922, 311,
            488,
        ],
        operations: r#"(?i)\blog(?:ger|ging|s)?\.\w+\(|console\.(?:log|error|debug|info|warn)|printstacktrace|traceback|fmt\.(?:print|errorf)|password|passwd|secret|credential|api_?key|authorization|private_?key|access_?token|redact"#,
        strong: "log logger logging password secret secrets token credential credentials redact mask authorization",
        weak: "debug error message config configuration export dump response header cookie env environment redirect session user key private trace exception print string audit store storage file cache request metadata status api encrypt",
    },
    Class {
        id: "resource",
        cwes: &[
            400, 401, 402, 403, 404, 405, 406, 407, 409, 410, 459, 460, 606, 674, 770, 771, 772, 773, 774,
            775, 776, 779, 789, 799, 834, 835, 920, 1050, 1284, 1325, 672, 911,
        ],
        operations: r#"make\(\[\]|ReadAll\(|\.read\(\)|readAll|toByteArray|Buffer\.(?:alloc\w*|concat)|with_capacity|reserve\(|new byte\[|while\s*\(?\s*(?:true|True|1)\b|\bfor\s*\{|for\s*\(\s*;\s*;|\bloop\s*\{|\bgo func|io\.Copy|(?i:inflate|gunzip|decompress|gzip|zlib|deflate)|LimitReader|MaxBytesReader|LimitedReader|(?i:max_?(?:size|len|length|depth|bytes|body|header|frame|conn)\w*|content_?length|timeout)|\.Close\(\)|\.close\(\)|setInterval"#,
        strong: "limit max size length buffer decode decoder decompress inflate chunk chunked frame stream depth recursion recursive parse parser",
        weak: "read reader header nested loop queue pool timeout connection conn body multipart memory cache allocate alloc count message packet websocket http window range batch unmarshal lexer token scanner close release goroutine handler server transport compress gzip visit walk skip reset data settings",
    },
    Class {
        id: "pattern",
        cwes: &[1333, 185, 186, 625, 777],
        operations: r#"new RegExp|RegExp\(|\bre\.(?:compile|match|search|sub|findall|fullmatch|split|finditer)|Regex::new|Pattern\.compile|regexp\.(?:Must)?Compile|\.(?:match|replace|split|matchAll|search)\(\s*/|/[^/\s][^/\n]*[+*]\)?[+*{][^/\n]*/|/\.(?:test|exec)\("#,
        strong: "regex regexp pattern re",
        weak: "match parse trim split tokenizer lexer validate validator email url version header replace rule rules color date strip block inline link highlight",
    },
    Class {
        id: "memory",
        cwes: &[
            118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 131, 190, 191, 192, 193, 194, 195,
            196, 197, 369, 415, 416, 457, 466, 468, 469, 476, 562, 587, 588, 590, 665, 672, 681, 682, 704,
            754, 761, 762, 763, 786, 787, 788, 805, 806, 822, 823, 824, 825, 843, 908, 909, 1284, 1335, 1339,
            401,
        ],
        operations: r#"\bunsafe\b|get_unchecked|from_raw_parts|set_len|transmute|MaybeUninit|ptr::|\*mut\b|\*const\b|as_(?:mut_)?ptr|mem(?:cpy|move|set)|strcpy|malloc|\bfree\(|unsafe\.Pointer|SliceHeader|uninitialized|mem::\w+|ManuallyDrop|\bas (?:usize|isize|u8|u16|u32|u64|i32|i64)\b|(?:Big|Little)Endian|\[[^\]:]*:[^\]]*\]|\[\w+\s*[+\-*]\s*\w+\]|\bu?int(?:8|16|32|64)?\(|unwrap\(\)|wrapping_|checked_|<<|>>"#,
        strong: "buffer buf unsafe raw ptr pointer slice alloc allocate allocator drop vec offset overflow memory uninit",
        weak: "decode decoder index length len size capacity array iter iterator read write copy parse shift byte bytes cast align nil null reserve insert remove extend string stack arena header packet reader number integer",
    },
    Class {
        id: "race",
        cwes: &[
            362, 363, 364, 366, 367, 368, 372, 413, 421, 543, 662, 663, 664, 667, 820, 821, 832, 833, 1223,
        ],
        operations: r#"sync\.\w+|\.(?:R|Try)?(?:Lock|Unlock)\(|\.(?:lock|unlock)\(|(?i:atomic)|\bgo func|unsafe impl|\bSend\b|\bSync\b|synchronized|volatile|Concurrent\w+|threading|\bselect\s*\{|\bchan\b|os\.(?:Stat|Lstat)|exists\(|PhantomData|UnsafeCell|RefCell"#,
        strong: "lock unlock mutex atomic concurrent race sync",
        weak: "async thread channel queue shared state ref cell guard once wait send cache session transaction pool task spawn slot swap context worker",
    },
    Class {
        id: "prototype",
        cwes: &[1321, 915, 471, 913],
        operations: r#"__proto__|\bconstructor\b|prototype|hasOwn|\bfor\s*\(\s*(?:const|let|var)?\s*\w+\s+(?:in|of)\s|Object\.(?:assign|keys|entries|create|setPrototypeOf|defineProperty)|\w+\[\w+\]\s*=[^=]|setattr\(|__class__|BeanUtils|\.reduce\("#,
        strong: "merge extend deep assign clone proto prototype defaults unflatten",
        weak: "set key keys object property path nested copy recursive parse query get value util utils mixin expand config options",
    },
    Class {
        id: "headers",
        cwes: &[444, 113, 93, 436, 644, 130, 235],
        operations: r#"(?i)\\r\\n|\\n|crlf|transfer-?encoding|content-?length|chunked|\.headers?\b|setheader|addheader|header\(\)|writehead"#,
        strong: "header headers chunked encoding http parser request",
        weak: "transfer content length host method body parse decoder codec response line field name value upgrade proxy pipeline message connection smtp mail cookie",
    },
    Class {
        id: "validation",
        cwes: &[
            20, 115, 131, 140, 147, 159, 166, 167, 168, 170, 172, 173, 174, 176, 177, 178, 179, 180, 181,
            182, 183, 184, 185, 187, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 241, 248, 252, 253,
            354, 390, 391, 392, 393, 394, 395, 396, 397, 436, 480, 573, 617, 628, 670, 682, 684, 691, 693,
            696, 697, 703, 705, 707, 710, 754, 755, 758, 807, 838, 840, 841, 1023, 1025, 1173, 1286, 1287,
            1288, 1289, 1284, 130, 15, 76, 471, 74, 372, 667, 1254, 349,
        ],
        operations: r#"(?i)\b(?:is_?|check_?|ensure_?)?(?:valid|verif|sanit|normali[sz]|escape|allow|deny|block|reject)\w*\(|\bparse\w*\(|\bdecode\w*\(|\bpanic\(|unwrap\(\)|\.expect\(|\bthrow\b|\braise\b|\bassert|unreachable!|parseint|atoi|\.(?:starts|ends)_?with\(|hasprefix|unquote|decodeuri|unescape"#,
        strong: "validate validator validation valid parse parser check decode normalize sanitize",
        weak: "request input field value type message length host url header encoding content name query param filter body verify allow deny block list rule convert number compare equal match schema proposal state handle handler process transaction evidence sync",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_class_is_usable() {
        let ids: std::collections::HashSet<_> = CLASSES.iter().map(|c| c.id).collect();
        assert_eq!(ids.len(), CLASSES.len());
        for class in CLASSES {
            assert!(!class.operation().is_match(""), "{}", class.id);
            let all: Vec<&str> = class.strong.split(' ').chain(class.weak.split(' ')).collect();
            let once: std::collections::HashSet<_> = all.iter().collect();
            assert_eq!(all.len(), once.len(), "a word is twice in {}", class.id);
        }
        assert!(!INPUT.is_match(""));
    }
}
