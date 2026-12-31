# Detection coverage

w4f passively identifies **162 products** — CDNs, WAFs, load balancers, gateways, bot-management add-ons and origin platforms. Each row lists the product, its role in the request path, and the passive signals that carry its detection (`block` is observed only under `--verify`).

This page is generated from the signature table by `scripts/gen_coverage.py`; a test keeps it in step. To check coverage from the CLI instead: `w4f --list-signatures` (or `--list-signatures json`).

## Edge (126)

Sits in front of the origin — a CDN, WAF, load balancer or gateway in the request path.

| Product | Signals |
|---|---|
| 360panyun | cname, header |
| 360wangzhanbao | cname, header |
| airee | header, cookie |
| airlock | cookie, block(verify) |
| akamai | net, cert, cname, ptr, header, cookie, block(verify) |
| aliyun | cname, header, cookie |
| anubis | cookie, block(verify) |
| apigee | header |
| apisix | header |
| arvancloud | net, cname, ptr, header |
| aws-app-runner | cname, ptr, header |
| aws-cloudfront | net, cname, ptr, header |
| aws-elb | cname, header |
| aws-global-accelerator | net, ptr |
| aws-waf | header, cookie, block(verify) |
| azion | cname, header |
| azure-api-management | cname, header |
| azure-appgw | header, cookie |
| azure-frontdoor | net, cname, ptr, header |
| azure-static-web-apps | cname |
| baffinbay | header |
| baidu-bfe | cname, header |
| baidu-cdn | header |
| baidu-yunjiasu | header |
| baishan | cname |
| barracuda | cookie |
| belugacdn | header, cookie |
| bitninja | block(verify) |
| bunkerweb | block(verify) |
| bunny | cname, header |
| bytedance | cname, header |
| cachefly | cname, header |
| cdn77 | net, cname, header |
| cdnetworks | cname |
| chaitin-safeline | cookie, block(verify) |
| chinacache | cname |
| cloudbric | cname, block(verify) |
| cloudflare | net, cert, cname, ptr, header, cookie, ech, block(verify) |
| cloudflare-waf | header, cookie |
| cloudflare-workers | header |
| cloudrity | header |
| comodo-cwatch | header |
| ddos-guard | header, cookie |
| deno-deploy | cname, header |
| dotdefender | header, block(verify) |
| edgecast | header |
| edgenext | cname |
| f5 | cert, header, cookie, block(verify) |
| f5-distributed-cloud | cname, header |
| fastly | net, cert, cname, ptr, header |
| fastly-waf | header, cookie |
| fly-io | net, cname, ptr, header |
| fortinet-webfilter | block(verify) |
| fortiweb | cname, header, cookie, block(verify) |
| framer | net, cname, header |
| gcore | cname, header |
| gcp-armor | header |
| github-pages | net, cname, header |
| google-cloud-run | cname, ptr, header |
| google-gfe | net, cert, ptr, header |
| gtm-gslb | cname |
| hinet-cdn | cname, header |
| hostinger | cname, header |
| huawei-cloud-cdn | cname, header |
| huawei-cloud-waf | header, cookie |
| imperva | net, cert, cname, ptr, header, cookie, block(verify) |
| imunify360 | header, block(verify) |
| indusface | cname, header |
| janusec | header, cookie, block(verify) |
| jd-cloud | cname, header |
| jiasule | cname, header, cookie |
| kakao | cname |
| keycdn | cname, header |
| knownsec | cname |
| kong | header |
| maxcdn | header |
| merlin-cdn | cname, header |
| modsecurity | header |
| myra | header |
| naver | cname, header |
| naxsi | header |
| nemesida | block(verify) |
| netease | cname |
| netlify | cname, header |
| netscaler | header, cookie |
| nsfocus | header |
| pantheon | net, cname, header |
| pepyaka | net, cname, header |
| prophaze | cname |
| qiniu | cname |
| qrator | header |
| radware | header, cookie |
| radware-cloud | cname, header |
| railway | net, cname, header |
| reblaze | header, cookie |
| render | net, cname, header |
| safedog | header, cookie |
| sakura | cname |
| section | header |
| shopify | net, cname, header, cookie |
| siteguard | cname, header |
| sonicwall | header |
| squarespace | net, cname, header |
| stackpath | header |
| sucuri | net, header, block(verify) |
| tencent-cdn | cname, header |
| tencent-edgeone | cname, ptr, header |
| tencent-gateway | header |
| threatx | block(verify) |
| tyk | header |
| uewaf | header |
| variti | header |
| vercel | net, cname, header |
| volcengine | cname, header |
| wallarm | header, block(verify) |
| wangsu | cname, header |
| webflow | net, cname, header |
| wedos | header |
| wordfence | header, block(verify) |
| wordpress-com | net, header |
| wordpress-vip | net, cname, header |
| wpengine | net, cname, header |
| wso2 | header |
| wswaf | header |
| zenedge | header |
| zscaler | header |

## Add-on (7)

A bot-management or security add-on layered on the edge, not a rival to it.

| Product | Signals |
|---|---|
| arkose | cookie |
| datadome | header, cookie |
| distil | block(verify) |
| kasada | header, cookie |
| perimeterx | header, cookie |
| queue-it | cname, cookie |
| shape-security | header, cookie |

## Origin (29)

The stack being fronted — object storage, PaaS or a hosting provider. A directly-reachable origin is a finding, never an edge.

| Product | Signals |
|---|---|
| acquia | cname, header |
| apache | header |
| aws-apigateway | header |
| aws-ec2 | ptr |
| aws-s3 | cname, header |
| azure-app-service | cname, cookie |
| caddy | header |
| contabo | ptr |
| envoy | header |
| github | header |
| google-cloud | ptr, header |
| haproxy | header, cookie |
| heroku | cname, header |
| hetzner | ptr |
| iis | header |
| kinsta | cname, header |
| leaseweb | ptr |
| linode | ptr |
| litespeed | header |
| nginx | header |
| openresty | header |
| oracle-cloud | net |
| ovh | ptr |
| platform-sh | cname, header |
| scaleway | ptr |
| sgw | header |
| tengine | header |
| varnish | header, cookie |
| vultr | ptr |
