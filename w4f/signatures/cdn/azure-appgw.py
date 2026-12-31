"""azure-appgw — cdn vendor signature. See _template.py for the schema."""

# Azure Application Gateway (L7 WAF/load-balancer edge). It usually FORWARDS
# the backend's Server header, so the server marker is rare; the cookie-based
# session-affinity cookie it sets (ApplicationGatewayAffinity[CORS]) is the
# common, product-specific distinctive marker.
VENDOR = {'name': 'azure-appgw', 'deployment': 'cloud',
 'headers': {'server': 'microsoft-azure-application-gateway'},
 'cookies': ['^ApplicationGatewayAffinity']}
