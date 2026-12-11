#!/usr/bin/python3
import hashlib,json,re,shlex,sys
raw=sys.stdin.buffer.read(1048577)
if not raw: sys.exit(67)
sys.excepthook=lambda *ignored:sys.stderr.write("Malformed native Apache inventory\n")
if len(raw)>1048576: raise SystemExit("Apache route authority exceeds its bound")
text=raw.decode("utf-8","strict");before,marker,config=text.partition("# In file:")
if not marker: raise SystemExit("Native Apache effective route authority is unavailable")
config=config.partition("\n")[2]
allowed={"listen","servername","serveralias","documentroot","alias","aliasmatch","scriptalias","redirect","redirectmatch","sslengine","sethandler","addhandler","proxypass","proxypassmatch","balancermember","rewriterule"}
blocked_values={"action","script","setinputfilter","requestheader","virtualdocumentroot","virtualdocumentrootip","substitute","forcetype","order","allow","deny","satisfy"}
controlled={"allowoverride":{"all","none"},"directoryindexredirect":{"off"},"fallbackresource":{"disabled"},"authmerging":{"off"},"accessfilename":{".htaccess"},"proxypreservehost":{"off","on"},"proxypassinterpolateenv":{"off"},"require":{"all granted","all denied","local"}}
lines=[]
pending_conditions=False
def selector(token):
    if len(token)>=2 and token.startswith("\"") and token.endswith("\""):
        token=token[1:-1]
    return token if re.fullmatch(r"[A-Za-z0-9_./\\^$|()*+!?:-]{1,256}",token) else None
def sanitized_flags(tokens, allowed_flags):
    if not tokens: return ""
    if len(tokens)==1 and re.fullmatch(r"\[[A-Za-z0-9,=]+\]",tokens[0]):
        items=tokens[0][1:-1].upper().split(",")
        if len(set(items))==len(items) and all(re.fullmatch(allowed_flags,item) for item in items):
            return " ["+",".join(items)+"]"
    return " [UNKNOWN]"
for line in config.splitlines():
    value=line.strip()
    if not value or value.startswith("#"): continue
    parts=value.split()
    name=parts[0].lower()
    if name=="rewritecond":
        pending_conditions=True
        if parts[1:]==["%{HTTP:Content-Type}","^application/x-www-form-urlencoded","[NC]"]:
            lines.append("RewriteCond %{HTTP:Content-Type} ^application/x-www-form-urlencoded [NC]");continue
        if parts[1:]==["%{HTTP:Content-Length}",">100000"]:
            lines.append("RewriteCond %{HTTP:Content-Length} >100000");continue
        subject=parts[1] if len(parts)>=3 else ""
        condition=parts[2] if len(parts)>=3 else ""
        # A mod_rewrite file/URL test or expanded lookup can perform work
        # before a later condition excludes this URI. Preserve that uncertainty.
        simple_subject=bool(re.fullmatch(r"%\{(?:REQUEST_URI|HTTP_HOST|HTTP:[A-Za-z0-9-]{1,64})\}",subject))
        simple_pattern=bool(re.fullmatch(r"[A-Za-z0-9_./\\^$|()*+!?:<>=\[\]-]{1,256}",condition)
                            and not condition.lstrip("!").startswith("-"))
        if not simple_subject or not simple_pattern:
            lines.append("RewriteCond UNKNOWN UNKNOWN [UNKNOWN]")
            continue
        path=selector(condition) if subject=="%{REQUEST_URI}" else None
        flags=sanitized_flags(parts[3:],r"NC|OR") if len(parts)>=3 else " [UNKNOWN]"
        if subject=="%{HTTP_HOST}" and condition.startswith("^") and condition.endswith("$"):
            exact=condition[1:-1].removesuffix("(?::[0-9]+)?")
            if all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label,re.I) for label in exact.split("\\.")):
                lines.append("RewriteCond %{HTTP_HOST} "+condition+flags);continue
        lines.append("RewriteCond "+("%{REQUEST_URI} "+path if path else "UNKNOWN UNKNOWN")+flags)
        continue
    if pending_conditions and name!="rewriterule":
        lines.append("SLSRewriteBoundary reset")
    pending_conditions=False
    if re.match(r"^<If\s",value,re.I):
        # Preserve only a connection-peer guard that excludes both loopbacks.
        # Redact private subnet details and every other expression.
        peer=r"%\{CONN_REMOTE_ADDR\}"
        loopbacks=peer+r" == \x27127\.0\.0\.1\x27 \|\| "+peer+r" == \x27::1\x27"
        subset=r"(?:"+peer+r" -ipmatch \x27[0-9.]{7,15}/[0-9]{1,2}\x27 \|\| )?"
        expression=r"(?:%\{HTTPS\} == \x27on\x27 && )?! \("+subset+loopbacks+r"\)"
        known=re.fullmatch(r"<(?i:If) \""+expression+r"\">",value)
        lines.append("<If \"! (%{CONN_REMOTE_ADDR} == \x27127.0.0.1\x27 || %{CONN_REMOTE_ADDR} == \x27::1\x27)\">" if known else "<If UNKNOWN>")
        continue
    if value.lower()=="</if>":
        lines.append("</If>");continue
    if re.match(r"^</?(?:VirtualHost|Directory|DirectoryMatch|Location|LocationMatch|Files|FilesMatch)\b",value,re.I):
        lines.append(value);continue
    if value.startswith("<"):
        lines.append("</SLSUnknown>" if value.startswith("</") else "<SLSUnknown>")
        continue
    if name=="directoryindex":
        reviewed={"index.php","index.html","index.htm","index.xhtml","index.cgi","index.pl"}
        lines.append(name+" "+(" ".join(parts[1:]) if parts[1:] and set(parts[1:])<=reviewed else "UNKNOWN")); continue
    if name in {"proxypreservehost","requestheader"}:
        # Apache retains quoted argument spelling in its effective inventory.
        parts=[re.sub(r"^([\x22\x27])([A-Za-z0-9:-]+)\1$",r"\2",word) for word in parts]
    if name in controlled:
        argument=" ".join(parts[1:]).lower()
        lines.append(name+" "+(argument if argument in controlled[name] else "UNKNOWN"));continue
    if name=="requestheader" and len(parts) in (3,4) and parts[1].lower()=="unset":
        header=parts[2].lower().removesuffix(":")
        modifier=[word.lower() for word in parts[3:]]
        if header in {"x-client-verify","x-client-s-dn"} and modifier in ([],["early"]):
            lines.append(" ".join(["requestheader","unset",header]+modifier));continue
    if name=="proxypassreverse":
        # Only the local literal prefix matters to the classifier. Never
        # forward a backend URI, including for an unsupported mapping.
        args=[re.sub(r"^([\x22\x27])([^\x22\x27\s]+)\1$",r"\2",word) for word in parts[1:]]
        if (len(args)==2 and re.fullmatch(r"/[A-Za-z0-9_./-]{0,255}",args[0])
                and "//" not in args[0] and not {".",".."}.intersection(args[0].split("/"))
                and re.fullmatch(r"(?:https?|wss?|balancer)://[A-Za-z0-9_./:@\[\]-]{1,2048}",args[1],re.I)):
            lines.append("ProxyPassReverse "+args[0]+" SLS_REDACTED_REVERSE")
        else:
            lines.append("ProxyPassReverse UNKNOWN")
        continue
    if name in blocked_values:
        lines.append(name+" UNKNOWN");continue
    if name in {"addtype","removetype"}:
        first=2 if name=="addtype" else 1
        valid=(len(parts)>first and all(re.fullmatch(r"\.?[A-Za-z0-9_-]{1,32}",p) for p in parts[first:]))
        handler=("application/x-httpd-php" if name=="addtype" and parts[1:2]==["application/x-httpd-php"] else "opaque")
        lines.append("AddHandler "+handler+" "+" ".join(parts[first:]) if valid else "AddHandler UNKNOWN");continue
    if name=="errordocument":
        literal=re.fullmatch(r"(?i:ErrorDocument)[ \t]+500[ \t]+\"[A-Za-z][A-Za-z0-9 .,!?-]{0,255}\"",value)
        argument="UNKNOWN"
        if literal: argument="500 \"Static error message\""
        elif parts[1:]==["500","default"]: argument="500 default"
        lines.append("ErrorDocument "+argument);continue
    if name=="proxyerroroverride":
        options=[word.lower() for word in parts[1:]]
        lines.append("ProxyErrorOverride "+(" ".join(options) if options in (["off"],["on","500"]) else "UNKNOWN"));continue
    if name not in allowed:
        lines.append("SLSApacheDirective "+(name if re.fullmatch(r"[a-z][a-z0-9_]{0,63}",name) else "unknown"))
        continue
    if name=="rewriterule" and re.search(r"[a-z][a-z0-9+.-]*://",value,re.I):
        source=selector(parts[1]) if len(parts)>=3 else None
        flags=sanitized_flags(parts[3:],r"R(?:=30[12378])?|L|END|NE|NC|F|G|P|QSA")
        lines.append("RewriteRule "+(source or "UNKNOWN")+" UNQUALIFIED_REMOTE_HANDLER"+flags)
        continue
    if name=="redirectmatch" and re.search(r"[a-z][a-z0-9+.-]*://",value,re.I):
        statuses={"permanent","temp","seeother","gone","301","302","303","307","308","410"}
        index=2 if len(parts)>1 and parts[1].lower() in statuses else 1
        source=selector(parts[index]) if len(parts)==index+2 else None
        prefix=(parts[1]+" " if index==2 else "")+source+" " if source else ""
        lines.append("RedirectMatch "+prefix+"UNQUALIFIED_REMOTE_HANDLER")
        continue
    if name in {"sethandler","addhandler","proxypass","proxypassmatch","balancermember","rewriterule","redirect","redirectmatch"} and re.search(r"(?:https?|fcgi)://",value,re.I) and not re.search(r"unix:/[^\s|]+\|fcgi://(?:localhost|127\.0\.0\.1|\[::1\])",value,re.I):
        try: parts=shlex.split(value,comments=True)
        except ValueError: parts=[]
        prefix=parts[1] if len(parts)>1 else ""
        if name=="redirect" and prefix in {"permanent","temp","seeother","gone","301","302","303","307","308","410"}:
            prefix=parts[2] if len(parts)>2 else ""
        # A literal local prefix is necessary to keep an unrelated route from
        # imposing its handler on SLL. Destination credentials never cross.
        scoped=name in {"proxypass","redirect"} and re.fullmatch(r"/[A-Za-z0-9_./-]{0,255}",prefix)
        value=name+(" "+prefix if scoped else "")+" UNQUALIFIED_REMOTE_HANDLER"
    lines.append(value)
vhost_lines=[]
for line in before.splitlines():
    if re.match(r"^\s*(?:(?:\*|_default_|[0-9.]+|\[[0-9a-f:]+\]):[0-9]+\s|port\s+[0-9]+\s+namevhost\s|(?:wild\s+)?alias\s)",line,re.I):
        vhost_lines.append(line)
    elif re.match(r"^\s*\S+:\S+\s+",line):
        # Retain incomplete binding authority without passing unparsed text.
        vhost_lines.append("UNCLASSIFIED_VHOST_BINDING")
vhosts="\n".join(vhost_lines)
config="\n".join(lines)
if len(vhosts.encode())>65536 or len(config.encode())>65536: raise SystemExit("Sanitized Apache route authority exceeds its environment bound")
print(json.dumps({"vhosts":vhosts,"config":config,"digest":hashlib.sha256(raw).hexdigest()},separators=(",",":")))
