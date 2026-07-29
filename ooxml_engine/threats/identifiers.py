"""
Canonical OOXML identifiers.

Protocol-level constants from OOXML / ECMA-376. These describe relationship
types, content types, and package locations — not threat policy.
"""


# class OoxmlIdentifiers:
#     # Relationship types
#     RELATIONSHIP_PREFIX = (
#         "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
#     )
#     RELATIONSHIP_HYPERLINK = RELATIONSHIP_PREFIX + "hyperlink"
#     RELATIONSHIP_OLE_OBJECT = RELATIONSHIP_PREFIX + "oleObject"
#     RELATIONSHIP_CONTROL = RELATIONSHIP_PREFIX + "control"
#     RELATIONSHIP_PACKAGE = RELATIONSHIP_PREFIX + "package"
#     RELATIONSHIP_XLM_MACRO_SHEET = RELATIONSHIP_PREFIX + "xlMacrosheet"
#     RELATIONSHIP_ATTACHED_TEMPLATE = RELATIONSHIP_PREFIX + "attachedTemplate"
#     RELATIONSHIP_IMAGE = RELATIONSHIP_PREFIX + "image"
#     RELATIONSHIP_CHART = RELATIONSHIP_PREFIX + "chart"
#     RELATIONSHIP_CUSTOM_XML = RELATIONSHIP_PREFIX + "customXml"

#     # Content types
#     CONTENT_TYPE_VBA_PROJECT = "application/vnd.ms-office.vbaProject"
#     CONTENT_TYPE_XLM_MACRO_SHEET = "application/vnd.ms-excel.macrosheet+xml"
#     CONTENT_TYPE_XLM_INTL_MACRO_SHEET = "application/vnd.ms-excel.intlmacrosheet+xml"
#     CONTENT_TYPE_ACTIVEX = "application/vnd.ms-office.activex"
#     CONTENT_TYPE_OLE_OBJECT = "application/vnd.ms-office.oleObject"

#     # Package directories
#     MEDIA_DIRECTORY = "/media/"
#     CUSTOM_XML_DIRECTORY = "/customXml/"
#     OLE_DIRECTORY = "/ole/"
#     EMBEDDINGS_DIRECTORY = "/embeddings/"
#     ACTIVEX_DIRECTORY = "/activex/"


# __all__ = [
#     "OoxmlIdentifiers",
# ]
class OoxmlIdentifiers:
    """
    Canonical OOXML relationship and content-type identifiers.

    Supports both ECMA-376 Transitional and ISO/IEC 29500 Strict OOXML
    relationship URIs.
    """

    # ------------------------------------------------------------------
    # Relationship URI prefixes
    # ------------------------------------------------------------------

    TRANSITIONAL_RELATIONSHIP_PREFIX = (
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
    )

    STRICT_RELATIONSHIP_PREFIX = (
        "http://purl.oclc.org/ooxml/officeDocument/relationships/"
    )
    @classmethod
    def normalize_relationship_type(cls, relationship_type: str) -> str:
        """
        Convert Strict relationship URIs to their canonical Transitional form.
        Transitional URIs are returned unchanged.
        """
        if relationship_type.startswith(cls.STRICT_RELATIONSHIP_PREFIX):
            suffix = relationship_type[len(cls.STRICT_RELATIONSHIP_PREFIX):]
            return cls.TRANSITIONAL_RELATIONSHIP_PREFIX + suffix

        return relationship_type

    
   
    RELATIONSHIP_HYPERLINK = (
        TRANSITIONAL_RELATIONSHIP_PREFIX + "hyperlink"
    )

    RELATIONSHIP_OLE_OBJECT = (
        TRANSITIONAL_RELATIONSHIP_PREFIX + "oleObject"
    )

    RELATIONSHIP_CONTROL = (
        TRANSITIONAL_RELATIONSHIP_PREFIX + "control"
    )
    
    RELATIONSHIP_OFFICE_DOCUMENT = (
        TRANSITIONAL_RELATIONSHIP_PREFIX + "officeDocument"
    )

    RELATIONSHIP_PACKAGE = (
        TRANSITIONAL_RELATIONSHIP_PREFIX + "package"
    )

    RELATIONSHIP_XLM_MACRO_SHEET = (
        TRANSITIONAL_RELATIONSHIP_PREFIX + "xlMacrosheet"
    )

    RELATIONSHIP_ATTACHED_TEMPLATE = (
        TRANSITIONAL_RELATIONSHIP_PREFIX + "attachedTemplate"
    )

    RELATIONSHIP_IMAGE = (
        TRANSITIONAL_RELATIONSHIP_PREFIX + "image"
    )

    RELATIONSHIP_CHART = (
        TRANSITIONAL_RELATIONSHIP_PREFIX + "chart"
    )

    RELATIONSHIP_CUSTOM_XML = (
        TRANSITIONAL_RELATIONSHIP_PREFIX + "customXml"
    )