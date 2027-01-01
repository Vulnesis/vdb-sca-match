package match

import "context"

// firmwareProducts reads the product names that are linked to the hardware
// identifiers ("FirmwareProduct"). A link that staff rejected is not used.
func firmwareProducts(ctx context.Context, q Querier, guids []string) ([]FirmwareName, error) {
	ids := lowerAll(guids)
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := q.Query(ctx, `
		SELECT DISTINCT vendor, product
		  FROM "FirmwareProduct"
		 WHERE "idType" = 'guid' AND "idValue" = ANY($1) AND state = 'active'`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FirmwareName
	for rows.Next() {
		var n FirmwareName
		if err := rows.Scan(&n.Vendor, &n.Product); err != nil {
			return nil, err
		}
		out = append(out, n)
	}

	return out, rows.Err()
}
