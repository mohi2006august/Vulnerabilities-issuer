# Test plugin: reports the request's protocol and whether GITHUB_TOKEN reached it.
request=$(cat)
case "$request" in
  *'"protocol":1'*) protocol=1 ;;
  *) protocol=unknown ;;
esac
if [ -n "$GITHUB_TOKEN" ]; then leak=leaked; else leak=clean; fi
printf '{"title":"Protocol %s %s","location":{"file":"app.py","line":3},"severity":"medium"}\n' "$protocol" "$leak"
