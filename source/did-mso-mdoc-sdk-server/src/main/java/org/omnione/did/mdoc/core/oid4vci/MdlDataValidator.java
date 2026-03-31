/*
 * Copyright 2026 OmniOne.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.omnione.did.mdoc.core.oid4vci;

import org.omnione.did.mdoc.constant.MdlDataElements;

import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

public class MdlDataValidator {

    // ISO 3166-1 alpha-2 country code regex (e.g., KR, US)
    private static final Pattern COUNTRY_CODE_PATTERN = Pattern.compile("^[A-Z]{2}$");

    // Regex to check if the string contains only Latin-1 (ISO/IEC 8859-1) characters
    private static final Pattern LATIN1_PATTERN = Pattern.compile("^[\\x00-\\xFF]*$");

    // Date validation regex (Compliant with ISO/IEC 18013-5 and RFC 3339)
    // full-date format (YYYY-MM-DD)
    private static final Pattern FULL_DATE_PATTERN = Pattern.compile("^\\d{4}-\\d{2}-\\d{2}$");
    // tdate format (YYYY-MM-DDThh:mm:ssZ, no fractional seconds allowed, 'Z' offset is mandatory)
    private static final Pattern TDATE_PATTERN = Pattern.compile("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$");

    // Standard allowed values for eye colour and hair colour
    private static final List<String> VALID_EYE_COLORS = Arrays.asList(
            "black", "blue", "brown", "dichromatic", "grey", "green",
            "hazel", "maroon", "pink", "unknown"
    );

    private static final List<String> VALID_HAIR_COLORS = Arrays.asList(
            "bald", "black", "blond", "brown", "grey", "red",
            "auburn", "sandy", "white", "unknown"
    );

    /**
     * Unified main function to validate the format and constraints of each mDL data element.
     *
     * @param identifier The identifier of the data element to validate (e.g., "family_name", "birth_date")
     * @param value The value to validate (String, Integer, Boolean, byte[], etc.)
     * @return true if valid and compliant with the standard, false otherwise
     */
    public static boolean validateElement(String identifier, Object value) {
        if (value == null) return false;

        switch (identifier) {
            // [String Constraints] Elements restricted to Latin-1 character set and max 150 characters
            case MdlDataElements.Mandatory.FAMILY_NAME:
            case MdlDataElements.Mandatory.GIVEN_NAME:
            case MdlDataElements.Mandatory.ISSUING_AUTHORITY:
            case MdlDataElements.Mandatory.DOCUMENT_NUMBER:
            case MdlDataElements.Optional.ADMINISTRATIVE_NUMBER:
            case MdlDataElements.Optional.BIRTH_PLACE:
            case MdlDataElements.Optional.RESIDENT_ADDRESS:
            case MdlDataElements.Optional.RESIDENT_CITY:
            case MdlDataElements.Optional.RESIDENT_STATE:
            case MdlDataElements.Optional.RESIDENT_POSTAL_CODE:
                if (!(value instanceof String)) return false;
                return isValidLatin1String((String) value, 150);

            // [Country Code] ISO 3166-1 alpha-2 validation
            case MdlDataElements.Mandatory.ISSUING_COUNTRY:
            case MdlDataElements.Optional.NATIONALITY:
            case MdlDataElements.Optional.RESIDENT_COUNTRY:
                if (!(value instanceof String)) return false;
                return COUNTRY_CODE_PATTERN.matcher((String) value).matches();

            // [Integer Data] Sex validation: Only 0, 1, or 2 are allowed
            case MdlDataElements.Optional.SEX:
                if (!(value instanceof Integer)) return false;
                int sex = (Integer) value;
                return sex == 0 || sex == 1 || sex == 2;

            // [Enum Data] Eye colour and hair colour validation
            case MdlDataElements.Optional.EYE_COLOUR:
                if (!(value instanceof String)) return false;
                return VALID_EYE_COLORS.contains((String) value);
            case MdlDataElements.Optional.HAIR_COLOUR:
                if (!(value instanceof String)) return false;
                return VALID_HAIR_COLORS.contains((String) value);

            // [Exception Strings] Names in national characters (Latin-1 constraint does not apply, full UTF-8 allowed)
            case MdlDataElements.Optional.FAMILY_NAME_NATIONAL_CHARACTER:
            case MdlDataElements.Optional.GIVEN_NAME_NATIONAL_CHARACTER:
                return value instanceof String;

            // [Numeric Data] Physical characteristics and age info (uint type)
            case MdlDataElements.Optional.HEIGHT:
            case MdlDataElements.Optional.WEIGHT:
            case MdlDataElements.Optional.AGE_IN_YEARS:
            case MdlDataElements.Optional.AGE_BIRTH_YEAR:
                if (!(value instanceof Integer)) return false;
                return (Integer) value >= 0;

            // Age over verification (bool type)
            case MdlDataElements.Optional.AGE_OVER_18:
            case MdlDataElements.Optional.AGE_OVER_19:
            case MdlDataElements.Optional.AGE_OVER_21:
                return value instanceof Boolean;

            // Binary data (bstr type) - portrait, biometric data, signature
            case MdlDataElements.Mandatory.PORTRAIT:
            case MdlDataElements.Optional.SIGNATURE_USUAL_MARK:
            case MdlDataElements.Optional.BIOMETRIC_TEMPLATE_FACE:
                return value instanceof byte[];

            // Birth date: Only 'full-date' allowed
            case MdlDataElements.Mandatory.BIRTH_DATE:
                if (!(value instanceof String)) return false;
                return FULL_DATE_PATTERN.matcher((String) value).matches();

            // Issue date and Expiry date:
            // Note: Document-level allows both 'full-date' and 'tdate' [1].
            // Driving Privilege level strictly requires 'full-date' [2],
            // but since they share the same key string ("issue_date", "expiry_date"),
            // we allow both here to prevent duplicate case errors.
            case MdlDataElements.Mandatory.ISSUE_DATE:
            case MdlDataElements.Mandatory.EXPIRY_DATE:
                if (!(value instanceof String)) return false;
                return FULL_DATE_PATTERN.matcher((String) value).matches() ||
                        TDATE_PATTERN.matcher((String) value).matches();

            // Portrait capture date: Only 'tdate' allowed
            case MdlDataElements.Optional.PORTRAIT_CAPTURE_DATE:
                if (!(value instanceof String)) return false;
                return TDATE_PATTERN.matcher((String) value).matches();


            default:
                // Dynamic identifiers like age attestation (e.g., "age_over_18", "age_over_21") -> check if bool
                if (identifier.startsWith("age_over_")) {
                    return value instanceof Boolean;
                }
                // Allow undefined or custom domestic fields to pass through by default
                return true;
        }
    }

    /**
     * Helper function to validate if a string uses only Latin-1 characters
     * and does not exceed the maximum allowed length.
     */
    private static boolean isValidLatin1String(String text, int maxLength) {
        if (text == null || text.length() > maxLength) {
            return false;
        }
        return LATIN1_PATTERN.matcher(text).matches();
    }
}