package dicom

// Implicit VR Little Endian data set codec (transfer syntax
// 1.2.840.10008.1.2, v0.3.0): tag (group u16le, element u16le),
// length u32le, value padded to even length. There are no VR
// letters on the wire, so decoding needs a data dictionary to
// recover VRs; tags missing from the dictionary decode as VR "UN"
// with the raw value preserved (re-encoding is byte-identical).
// Undefined length (0xFFFFFFFF) is rejected, as in the explicit
// codec. The DIMSE command set already used this encoding
// (EncodeCommandDataset); this file is for data sets.

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// DefaultVRDictionary maps common tags to their VRs for implicit-VR
// decoding. It is a subset (command elements, patient/study/series
// identification); pass your own dictionary to
// DecodeDatasetImplicitWithDictionary for anything else.
var DefaultVRDictionary = map[Tag]string{
	TagCommandGroupLength:        "UL",
	TagAffectedSOPClassUID:       "UI",
	TagRequestedSOPClassUID:      "UI",
	TagCommandField:              "US",
	TagMessageID:                 "US",
	TagMessageIDBeingRespondedTo: "US",
	TagMoveDestination:           "AE",
	TagPriority:                  "US",
	TagDataSetType:               "US",
	TagStatus:                    "US",
	TagAffectedSOPInstanceUID:    "UI",
	TagRequestedSOPInstanceUID:   "UI",
	TagNumberOfRemainingSubops:   "US",
	TagNumberOfCompletedSubops:   "US",
	TagNumberOfFailedSubops:      "US",
	TagNumberOfWarningSubops:     "US",
	TagSOPClassUID:               "UI",
	TagSOPInstanceUID:            "UI",
	{0x0008, 0x0020}:             "DA", // Study Date
	{0x0008, 0x0030}:             "TM", // Study Time
	{0x0008, 0x0050}:             "SH", // Accession Number
	{0x0008, 0x0080}:             "LO", // Institution Name
	{0x0008, 0x0090}:             "PN", // Referring Physician
	{0x0008, 0x1030}:             "LO", // Study Description
	TagModality:                  "CS",
	TagPatientName:               "PN",
	TagPatientID:                 "LO",
	{0x0010, 0x0030}:             "DA", // Patient Birth Date
	{0x0010, 0x0040}:             "CS", // Patient Sex
	TagStudyInstance:             "UI",
	{0x0020, 0x0010}:             "SH", // Study ID
	TagSeriesInstance:            "UI",
	{0x0020, 0x0011}:             "IS", // Series Number
	{0x0020, 0x0013}:             "IS", // Instance Number
	{0x0028, 0x0002}:             "US", // Samples per Pixel
	{0x0028, 0x0004}:             "CS", // Photometric Interpretation
	{0x0028, 0x0010}:             "US", // Rows
	{0x0028, 0x0011}:             "US", // Columns
	{0x0028, 0x0100}:             "US", // Bits Allocated
	{0x0028, 0x0101}:             "US", // Bits Stored
	{0x0028, 0x0102}:             "US", // High Bit
	{0x0028, 0x0103}:             "US", // Pixel Representation
	TagPixelData:                 "OW",
}

// EncodeDatasetImplicit serialises d as Implicit VR Little Endian.
// Element VRs (when known) only choose the pad byte; "UN"/unknown
// VRs pad with zero. Odd-length values are padded to even.
func EncodeDatasetImplicit(d *Dataset) ([]byte, error) {
	if d == nil {
		return nil, nil
	}
	var out []byte
	for _, e := range d.Elements {
		padded := len(e.Value)
		if padded%2 == 1 {
			padded++
		}
		out = binary.LittleEndian.AppendUint16(out, e.Tag.Group)
		out = binary.LittleEndian.AppendUint16(out, e.Tag.Elem)
		out = binary.LittleEndian.AppendUint32(out, uint32(padded))
		out = append(out, e.Value...)
		if padded != len(e.Value) {
			out = append(out, padByte(e.VR))
		}
	}
	return out, nil
}

// DecodeDatasetImplicit parses an Implicit VR LE data set using
// DefaultVRDictionary (unknown tags become VR "UN").
func DecodeDatasetImplicit(b []byte) (*Dataset, error) {
	return DecodeDatasetImplicitWithDictionary(b, DefaultVRDictionary)
}

// DecodeDatasetImplicitWithDictionary parses with a caller-supplied
// tag->VR dictionary (nil means every element decodes as "UN").
func DecodeDatasetImplicitWithDictionary(b []byte, dict map[Tag]string) (*Dataset, error) {
	d := &Dataset{}
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, fmt.Errorf("dicom: truncated implicit element header (%d bytes left): %w", len(b), kernel.ErrMalformed)
		}
		tag := Tag{binary.LittleEndian.Uint16(b[0:2]), binary.LittleEndian.Uint16(b[2:4])}
		n := binary.LittleEndian.Uint32(b[4:8])
		if n == 0xFFFFFFFF {
			return nil, fmt.Errorf("dicom: undefined length at %s not supported: %w", tag, kernel.ErrMalformed)
		}
		if int64(n) > int64(len(b)-8) {
			return nil, fmt.Errorf("dicom: truncated implicit value at %s (want %d, have %d): %w",
				tag, n, len(b)-8, kernel.ErrMalformed)
		}
		vr := "UN"
		if dict != nil {
			if v, ok := dict[tag]; ok {
				vr = v
			}
		}
		value := append([]byte(nil), b[8:8+n]...)
		d.Elements = append(d.Elements, Element{Tag: tag, VR: vr, Value: value})
		b = b[8+n:]
	}
	return d, nil
}

// EncodeSequenceImplicit builds an SQ value whose items are implicit
// VR data sets (defined-length items only, as EncodeSequence).
func EncodeSequenceImplicit(items []*Dataset) ([]byte, error) {
	var out []byte
	for _, item := range items {
		body, err := EncodeDatasetImplicit(item)
		if err != nil {
			return nil, err
		}
		out = binary.LittleEndian.AppendUint16(out, 0xFFFE)
		out = binary.LittleEndian.AppendUint16(out, 0xE000)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(body)))
		out = append(out, body...)
	}
	return out, nil
}

// DecodeSequenceImplicit parses defined-length SQ items whose
// contents are implicit VR data sets.
func DecodeSequenceImplicit(b []byte, dict map[Tag]string) ([]*Dataset, error) {
	var items []*Dataset
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, fmt.Errorf("dicom: truncated sequence item header: %w", kernel.ErrMalformed)
		}
		group := binary.LittleEndian.Uint16(b[0:2])
		elem := binary.LittleEndian.Uint16(b[2:4])
		n := binary.LittleEndian.Uint32(b[4:8])
		if group != 0xFFFE || elem != 0xE000 {
			return nil, fmt.Errorf("dicom: expected item tag (FFFE,E000), got (%04X,%04X): %w", group, elem, kernel.ErrMalformed)
		}
		if n == 0xFFFFFFFF || int64(n) > int64(len(b)-8) {
			return nil, fmt.Errorf("dicom: bad implicit sequence item length %d: %w", n, kernel.ErrMalformed)
		}
		ds, err := DecodeDatasetImplicitWithDictionary(b[8:8+n], dict)
		if err != nil {
			return nil, err
		}
		items = append(items, ds)
		b = b[8+n:]
	}
	return items, nil
}
